"""
Vega Alerts and Incidents Connector.

Reads the Vega incidents that changed since the last run and sends each
incident's signals as SecOps alerts that share the grouping identifier
``Vega:incident:<id>``, so one incident is one case and one signal is one
alert. The Sync Cases job maintains the case itself.
"""

from __future__ import annotations

import json
import sys
import time
from contextlib import contextmanager, suppress
from typing import TYPE_CHECKING

from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution
from soar_sdk.SiemplifyUtils import output_handler

from ..core.AlertPackager import create_alerts
from ..core.connection import resolve_connection
from ..core.constants import (
    ALERT_LIMIT_PROPERTY_KEY,
    CHECKPOINT_PROPERTY_KEY,
    CONNECTOR_NAME,
    CONNECTOR_REQUESTS_PER_MINUTE,
    DEVICE_PRODUCT,
    GROUPING_CHECK_GRACE_RUNS,
    GROUPING_CHECK_PROPERTY_KEY,
    INGEST_MAX_ALERTS_PER_RUN,
    INGEST_STOP_BUFFER_SECONDS,
    LEGACY_FILTERS_PROPERTY_KEY,
    MAX_ALERTS_IN_CASE_DEFAULT,
    MAX_ALERTS_IN_CASE_MAX,
    MAX_ALERTS_IN_CASE_MIN,
    MAX_EVENTS_PER_ALERT_DEFAULT,
    MAX_EVENTS_PER_ALERT_MAX,
    MAX_EVENTS_PER_ALERT_MIN,
    PARAM_ACCESS_KEY,
    PARAM_ACCESS_KEY_ID,
    PARAM_API_ROOT,
    PARAM_BACKFILL,
    PARAM_GROUPING_VERIFIED,
    PARAM_INCIDENT_INVESTIGATION_STATUSES,
    PARAM_INCIDENT_SEVERITIES,
    PARAM_INCIDENT_USER_STATUSES,
    PARAM_INCIDENT_VERDICTS,
    PARAM_INCLUDE_BENIGN,
    PARAM_LOOKBACK,
    PARAM_MAX_ALERTS_IN_CASE,
    PARAM_MAX_EVENTS_IN_ALERT,
    PARAM_PYTHON_TIMEOUT,
    PARAM_VERIFY_SSL,
    PARAM_WAIT_FOR_VERDICT,
    PYTHON_PROCESS_TIMEOUT_DEFAULT,
    PYTHON_TIMEOUT_MAX,
    PYTHON_TIMEOUT_MIN,
    SECOPS_DEFAULT_ALERTS_PER_CASE,
    TEST_RUN_MAX_FETCH,
    TRIAGED_INVESTIGATION_STATUSES,
    VERDICTS_WITHOUT_BENIGN,
)
from ..core.IngestionPipeline import IngestionPipeline
from ..core.secops_cases import alert_grouping_limit, grouping_rule_problem
from ..core.utils import (
    ConnectorConfig,
    coerce_int_in_range,
    format_test_connection_summary,
    format_user_facing_error,
    parse_int_in_range,
    truthy,
    validate_connector_fields,
)
from ..core.VegaManager import VegaClientConfig, VegaManager

if TYPE_CHECKING:
    from collections.abc import Iterator

    from soar_sdk.SiemplifyConnectorsDataModel import AlertInfo
    from TIPCommon.types import SingleJson


def _connector_id(siemplify: SiemplifyConnectorExecution) -> str:
    """Return the connector instance identifier used for context properties."""
    return str(siemplify.context.connector_info.identifier)


def _read_json(siemplify: SiemplifyConnectorExecution, identifier: str, key: str) -> SingleJson:
    """Load a JSON object from connector context, or {} when missing/invalid."""
    raw = siemplify.get_connector_context_property(identifier=identifier, property_key=key)
    if not raw:
        return {}
    data = json.loads(raw)
    return data if isinstance(data, dict) else {}


def _write_json(
    siemplify: SiemplifyConnectorExecution,
    identifier: str,
    key: str,
    payload: SingleJson,
) -> None:
    """Persist a JSON object to connector context."""
    siemplify.set_connector_context_property(
        identifier=identifier,
        property_key=key,
        property_value=json.dumps(payload or {}),
    )


@contextmanager
def _mute_siemplify_logs(siemplify: SiemplifyConnectorExecution) -> Iterator[None]:
    """Keep test-connection output to the friendly summary or field error."""
    logger = getattr(siemplify, "LOGGER", None)
    if logger is None:
        yield
        return
    names = ("info", "error", "warning", "warn", "debug", "exception")
    original = {name: getattr(logger, name, None) for name in names}

    def _noop(*_args: object, **_kwargs: object) -> None:
        return None

    for name, method in original.items():
        if callable(method):
            setattr(logger, name, _noop)
    try:
        yield
    finally:
        for name, method in original.items():
            if method is not None:
                setattr(logger, name, method)


def _clear_captured_output(siemplify: SiemplifyConnectorExecution) -> None:
    """Drop SDK noise (overflow_settings, stack traces) from test output."""
    logger = getattr(siemplify, "LOGGER", None)
    rows = getattr(logger, "_log_rows", None) if logger is not None else None
    if isinstance(rows, list):
        rows.clear()
    stdout = getattr(sys, "stdout", None)
    if stdout is not None and hasattr(stdout, "truncate") and hasattr(stdout, "seek"):
        with suppress(Exception):
            stdout.truncate(0)
            stdout.seek(0)
    stderr = getattr(sys, "stderr", None)
    if stderr is not None and hasattr(stderr, "truncate") and hasattr(stderr, "seek"):
        with suppress(Exception):
            stderr.truncate(0)
            stderr.seek(0)


def _environment(siemplify: SiemplifyConnectorExecution) -> str:
    try:
        return str(siemplify.context.connector_info.environment or "")
    except Exception:
        return ""


def _read_params(siemplify: SiemplifyConnectorExecution) -> SingleJson:
    """Read connector configuration parameters into a plain dict.

    The Vega key is the connector's own when its two key fields are filled,
    else the key of the Vega integration instance of the connector's
    environment, with that instance's API Root and Verify SSL.
    """
    connection = resolve_connection(
        siemplify,
        {
            PARAM_API_ROOT: siemplify.extract_connector_param(param_name=PARAM_API_ROOT),
            PARAM_ACCESS_KEY_ID: siemplify.extract_connector_param(param_name=PARAM_ACCESS_KEY_ID),
            PARAM_ACCESS_KEY: siemplify.extract_connector_param(param_name=PARAM_ACCESS_KEY),
            PARAM_VERIFY_SSL: siemplify.extract_connector_param(param_name=PARAM_VERIFY_SSL),
        },
        _environment(siemplify),
        "connector",
    )
    return {
        "api_root": connection.api_root,
        "access_key_id": connection.access_key_id,
        "access_key": connection.access_key,
        "verify_ssl": "true" if connection.verify_ssl else "false",
        "key_source": connection.source,
        "lookback_minutes": siemplify.extract_connector_param(param_name=PARAM_LOOKBACK, default_value="5"),
        "backfill_days": siemplify.extract_connector_param(param_name=PARAM_BACKFILL, default_value="1"),
        "max_alerts_in_case": siemplify.extract_connector_param(
            param_name=PARAM_MAX_ALERTS_IN_CASE,
            is_mandatory=False,
            default_value="",
        )
        or str(MAX_ALERTS_IN_CASE_DEFAULT),
        "max_events_in_alert": siemplify.extract_connector_param(
            param_name=PARAM_MAX_EVENTS_IN_ALERT,
            is_mandatory=False,
            default_value=str(MAX_EVENTS_PER_ALERT_DEFAULT),
        ),
        "grouping_verified": siemplify.extract_connector_param(
            param_name=PARAM_GROUPING_VERIFIED, is_mandatory=False, default_value="false"
        ),
        "incident_severities": siemplify.extract_connector_param(
            param_name=PARAM_INCIDENT_SEVERITIES, default_value=""
        ),
        "incident_user_statuses": siemplify.extract_connector_param(
            param_name=PARAM_INCIDENT_USER_STATUSES, default_value=""
        ),
        **_triage_filters(siemplify),
        "python_timeout": siemplify.extract_connector_param(
            param_name=PARAM_PYTHON_TIMEOUT,
            default_value=PYTHON_PROCESS_TIMEOUT_DEFAULT,
        ),
    }


def _triage_filters(siemplify: SiemplifyConnectorExecution) -> dict[str, str]:
    """Which investigation states and verdicts let an incident get its case, from Wait for Vega Verdict and
    Include Benign Incidents.

    A connector instance saved by an earlier build, and not updated since,
    has the two lists those switches replaced. Its lists stand as they are.
    """
    saved = getattr(siemplify, "parameters", None) or {}
    if PARAM_INCIDENT_INVESTIGATION_STATUSES in saved or PARAM_INCIDENT_VERDICTS in saved:
        legacy = {
            "incident_investigation_statuses": str(saved.get(PARAM_INCIDENT_INVESTIGATION_STATUSES) or ""),
            "incident_verdicts": str(saved.get(PARAM_INCIDENT_VERDICTS) or ""),
        }
        # Kept so that, once the instance is updated, the connector can say what its two switches changed.
        with suppress(Exception):
            _write_json(siemplify, _connector_id(siemplify), LEGACY_FILTERS_PROPERTY_KEY, legacy)
        return legacy
    wait = truthy(siemplify.extract_connector_param(param_name=PARAM_WAIT_FOR_VERDICT, default_value="true"))
    benign = truthy(siemplify.extract_connector_param(param_name=PARAM_INCLUDE_BENIGN, default_value="false"))
    chosen = {
        "incident_investigation_statuses": TRIAGED_INVESTIGATION_STATUSES if wait else "",
        "incident_verdicts": "" if benign else VERDICTS_WITHOUT_BENIGN,
    }
    _tell_what_the_update_changed(siemplify, wait=wait, benign=benign)
    return chosen


def _tell_what_the_update_changed(siemplify: SiemplifyConnectorExecution, *, wait: bool, benign: bool) -> None:
    """Once, after an instance of an earlier build was updated: where the two switches differ from its lists."""
    try:
        legacy = _read_json(siemplify, _connector_id(siemplify), LEGACY_FILTERS_PROPERTY_KEY)
    except Exception:
        return
    if not legacy or legacy.get("told"):
        return
    statuses = {item.strip().upper() for item in str(legacy.get("incident_investigation_statuses") or "").split(",")}
    verdicts = {item.strip().upper() for item in str(legacy.get("incident_verdicts") or "").split(",")}
    waited = bool(statuses - {""}) and not statuses & {"NEW", "INVESTIGATING"}
    took_benign = not (verdicts - {""}) or "BENIGN" in verdicts
    changes = []
    if waited != wait:
        changes.append(
            f"{PARAM_WAIT_FOR_VERDICT} is {'on' if wait else 'off'}: a new incident's case now opens "
            + ("when Vega's investigation ends, at most 15 minutes later." if wait else "at once.")
        )
    if took_benign != benign:
        changes.append(
            f"{PARAM_INCLUDE_BENIGN} is {'on' if benign else 'off'}: incidents Vega found benign "
            + ("now get a case." if benign else "now get no case.")
        )
    if changes:
        siemplify.LOGGER.warn(
            "This connector instance was updated, and two switches replaced its lists "
            f"{PARAM_INCIDENT_INVESTIGATION_STATUSES} and {PARAM_INCIDENT_VERDICTS}. "
            + " ".join(changes)
            + " Change the switches in the connector to go back to how it worked."
        )
    with suppress(Exception):
        _write_json(siemplify, _connector_id(siemplify), LEGACY_FILTERS_PROPERTY_KEY, {**legacy, "told": 1})


def _validate_params(params: SingleJson) -> None:
    """Raise when required connector fields fail validation."""
    validate_connector_fields(
        ConnectorConfig(
            api_root=params["api_root"],
            access_key_id=params["access_key_id"],
            access_key=params["access_key"],
            lookback_minutes=params["lookback_minutes"],
            backfill_days=params["backfill_days"],
            incident_severities=params["incident_severities"],
            incident_user_statuses=params["incident_user_statuses"],
            incident_investigation_statuses=params["incident_investigation_statuses"],
            incident_verdicts=params["incident_verdicts"],
            python_timeout=params["python_timeout"],
        )
    )


def _resolve_max_limits(params: SingleJson) -> tuple[int, int, list[str]]:
    """Resolve Max Alerts / Max Events, falling back to defaults when invalid."""
    notes: list[str] = []
    max_alerts, alert_note = coerce_int_in_range(
        params.get("max_alerts_in_case"),
        PARAM_MAX_ALERTS_IN_CASE,
        -(10**9),
        10**9,
        MAX_ALERTS_IN_CASE_DEFAULT,
    )
    if alert_note:
        notes.append(alert_note)
    elif not MAX_ALERTS_IN_CASE_MIN <= max_alerts <= MAX_ALERTS_IN_CASE_MAX:
        # A value outside the range becomes the nearest allowed one: 0 becomes 1.
        nearest = min(max(max_alerts, MAX_ALERTS_IN_CASE_MIN), MAX_ALERTS_IN_CASE_MAX)
        notes.append(
            f"{PARAM_MAX_ALERTS_IN_CASE} {max_alerts} is outside {MAX_ALERTS_IN_CASE_MIN}-{MAX_ALERTS_IN_CASE_MAX}; "
            f"using {nearest}."
        )
        max_alerts = nearest
    max_events, event_note = coerce_int_in_range(
        params.get("max_events_in_alert"),
        PARAM_MAX_EVENTS_IN_ALERT,
        MAX_EVENTS_PER_ALERT_MIN,
        MAX_EVENTS_PER_ALERT_MAX,
        MAX_EVENTS_PER_ALERT_DEFAULT,
    )
    if event_note:
        notes.append(event_note)
    return max_alerts, max_events, notes


_GROUPING_PROBLEMS = {
    "missing": (
        "SecOps has no alert grouping rule for product Vega, and without it the signals of one incident would not "
        "arrive in one case. The Sync Cases job creates the rule on its first run, once. To add it by hand: "
        "Settings, Alert Grouping, a rule with Category Product, Product Vega, Group By Source Grouping Identifier."
    ),
    "other": (
        "The alert grouping rule for product Vega does not group by Source Grouping Identifier, so the signals of "
        "one incident would not arrive in one case. Change the rule under Settings, Alert Grouping: Group By "
        "Source Grouping Identifier."
    ),
}


_GROUPING_UNVERIFIED = (
    "The connector could not check how SecOps groups the alerts of product Vega. One incident is one case only "
    "while a rule groups product Vega by Source Grouping Identifier. Confirm that under Settings, Alert Grouping, "
    "then turn on the connector parameter Alert Grouping Verified."
)


def _grouping_block(siemplify: SiemplifyConnectorExecution, params: SingleJson, *, remember: bool = True) -> str:
    """Why the connector must not send now, or "" when it may.

    It sends when SecOps says that a rule groups product Vega by source
    grouping identifier. Where SecOps cannot be asked, an administrator
    says so with Alert Grouping Verified. A check that worked and then
    stops answering does not stop the connector at once: it goes on for
    about an hour of runs.
    """
    problem = grouping_rule_problem(siemplify, DEVICE_PRODUCT)
    identifier = _connector_id(siemplify)
    try:
        seen = _read_json(siemplify, identifier, GROUPING_CHECK_PROPERTY_KEY)
    except Exception:
        seen = {}
    if problem in _GROUPING_PROBLEMS:
        if remember and seen.get("ok"):
            # The rule is gone or wrong now: an earlier good check no longer counts for anything.
            try:
                _write_json(siemplify, identifier, GROUPING_CHECK_PROPERTY_KEY, {"ok": 0, "misses": 0})
            except Exception as error:
                siemplify.LOGGER.warn(f"Unable to clear the saved alert grouping check: {error}")
        return _GROUPING_PROBLEMS[problem]
    misses = int(seen.get("misses") or 0) + 1 if problem else 0
    allowed = (
        not problem
        or truthy(params.get("grouping_verified"))
        or (bool(seen.get("ok")) and misses <= GROUPING_CHECK_GRACE_RUNS)
    )
    if remember and (problem or not seen.get("ok") or seen.get("misses")):
        try:
            _write_json(
                siemplify,
                identifier,
                GROUPING_CHECK_PROPERTY_KEY,
                {"ok": 1 if not problem else seen.get("ok") or 0, "misses": misses},
            )
        except Exception as error:
            siemplify.LOGGER.warn(f"Unable to save the alert grouping check: {error}")
    if allowed and problem:
        siemplify.LOGGER.info(
            "SecOps did not let the connector check the alert grouping rule for product Vega; it goes by "
            + ("Alert Grouping Verified." if truthy(params.get("grouping_verified")) else "its last check.")
        )
    return "" if allowed else _GROUPING_UNVERIFIED


def _secops_alert_limit(siemplify: SiemplifyConnectorExecution) -> int | None:
    """SecOps's own limit of alerts per case, or None when it cannot be read.

    Above it SecOps starts a second case for the same incident. The Sync
    Cases job merges such cases again, but a case that never splits is
    better, so the connector stays within the limit where it can read it.
    """
    identifier = _connector_id(siemplify)
    try:
        limit = alert_grouping_limit(siemplify)
    except Exception:
        limit = None
    try:
        known = _read_json(siemplify, identifier, ALERT_LIMIT_PROPERTY_KEY).get("limit")
        if limit is None:
            # One failed read must not change how many signals a case gets: the last answer stands.
            return int(known) if known else None
        if limit != known:
            _write_json(siemplify, identifier, ALERT_LIMIT_PROPERTY_KEY, {"limit": limit})
    except Exception as error:
        siemplify.LOGGER.warn(f"Unable to read or save SecOps's limit of alerts per case: {error}")
    return limit


def _build_manager_and_pipeline(
    siemplify: SiemplifyConnectorExecution,
    params: SingleJson,
) -> tuple[VegaManager, IngestionPipeline, int, list[str]]:
    """Construct VegaManager and IngestionPipeline from connector params."""
    max_alerts, max_events, notes = _resolve_max_limits(params)
    limit = None if params.get("is_test_run") else _secops_alert_limit(siemplify)
    if limit is not None and limit < max_alerts:
        siemplify.LOGGER.info(
            f"SecOps groups at most {limit} alerts into one case (Settings, Alert Grouping), so a case gets the "
            f"{limit} highest-ranked signals of its incident, not {max_alerts}."
        )
        max_alerts = limit
    elif limit is None and not params.get("is_test_run") and max_alerts == MAX_ALERTS_IN_CASE_DEFAULT:
        # The default means "as many as SecOps allows". Where that cannot be read, SecOps's own default is the
        # safe number: above the real limit SecOps would start a second case for the same incident.
        siemplify.LOGGER.info(
            f"SecOps's limit of alerts per case cannot be read here, so a case gets the "
            f"{SECOPS_DEFAULT_ALERTS_PER_CASE} highest-ranked signals of its incident. To change that, set "
            f"{PARAM_MAX_ALERTS_IN_CASE} to the value of Max. alerts grouped into a case in SecOps."
        )
        max_alerts = SECOPS_DEFAULT_ALERTS_PER_CASE
    for note in notes:
        siemplify.LOGGER.warn(note)
    manager = VegaManager(
        VegaClientConfig(
            api_root=params["api_root"],
            access_key_id=params["access_key_id"],
            access_key=params["access_key"],
            verify_ssl=truthy(params.get("verify_ssl", True)),
            requests_per_minute=CONNECTOR_REQUESTS_PER_MINUTE,
        ),
        logger_instance=siemplify.LOGGER,
        soar=siemplify,
    )
    pipeline = IngestionPipeline(
        manager=manager,
        lookback_minutes=params["lookback_minutes"],
        backfill_days=params["backfill_days"],
        incident_severities=params["incident_severities"],
        incident_user_statuses=params["incident_user_statuses"],
        incident_investigation_statuses=params["incident_investigation_statuses"],
        incident_verdicts=params["incident_verdicts"],
        max_alerts_in_case=max_alerts,
        max_events_in_alert=max_events,
        max_fetch=TEST_RUN_MAX_FETCH if params.get("is_test_run") else INGEST_MAX_ALERTS_PER_RUN,
        logger_instance=siemplify.LOGGER,
    )
    return manager, pipeline, max_events, notes


def _compute_deadline(python_timeout: object) -> float:
    """Return a monotonic deadline that leaves buffer before connector timeout."""
    timeout_seconds = parse_int_in_range(
        python_timeout,
        PARAM_PYTHON_TIMEOUT,
        PYTHON_TIMEOUT_MIN,
        PYTHON_TIMEOUT_MAX,
        default=int(PYTHON_PROCESS_TIMEOUT_DEFAULT),
    )
    # Stop early enough to hand the alerts over and save the position, also when the timeout is short.
    buffer = min(INGEST_STOP_BUFFER_SECONDS, timeout_seconds * 0.4)
    return time.monotonic() + (timeout_seconds - buffer)


def _run_test_connection(siemplify: SiemplifyConnectorExecution, params: SingleJson) -> tuple[list[AlertInfo], str]:
    """Ping Vega, preview matching records, and return sample AlertInfo packages."""
    _validate_params(params)
    _manager, pipeline, _max_events, notes = _build_manager_and_pipeline(siemplify, params)
    _manager.test_connection()
    blocked = _grouping_block(siemplify, params, remember=False)
    if blocked:
        notes = [*notes, f"The connector sends nothing yet. {blocked}"]
    preview = pipeline.preview()
    # Test UI: keep packages light so up to TEST_RUN_MAX_FETCH samples return.
    alerts = create_alerts(preview.get("records") or [], siemplify, None, max_events_in_alert=0)
    summary = format_test_connection_summary(
        incident_count=preview.get("incident_count") or 0,
        sample_count=len(alerts),
        notes=notes,
    )
    return alerts, summary


def _run_ingest(siemplify: SiemplifyConnectorExecution, params: SingleJson) -> list[AlertInfo]:
    """Run one ingest cycle and update the checkpoint."""
    _validate_params(params)
    blocked = _grouping_block(siemplify, params)
    if blocked:
        # Nothing is read and the position stays where it is: the next run starts from the same place.
        siemplify.LOGGER.error(f"Nothing is sent yet: {blocked}")
        if not _read_json(siemplify, _connector_id(siemplify), CHECKPOINT_PROPERTY_KEY):
            # A connector that waits from its first run starts later from where it would have started now.
            _manager, pipeline, _max_events, _notes = _build_manager_and_pipeline(siemplify, params)
            _write_json(siemplify, _connector_id(siemplify), CHECKPOINT_PROPERTY_KEY, pipeline.first_position())
        return []
    _manager, pipeline, max_events, _notes = _build_manager_and_pipeline(siemplify, params)
    checkpoint = _read_json(siemplify, _connector_id(siemplify), CHECKPOINT_PROPERTY_KEY)
    deadline = _compute_deadline(params["python_timeout"])
    summary = pipeline.run(checkpoint=checkpoint, deadline_monotonic=deadline)
    records = summary.get("records") or []
    alerts = create_alerts(records, siemplify, siemplify.LOGGER, max_events_in_alert=max_events)
    siemplify.LOGGER.info(f"Handing {len(alerts)} alert(s) to SecOps.")
    _write_json(
        siemplify,
        _connector_id(siemplify),
        CHECKPOINT_PROPERTY_KEY,
        summary.get("checkpoint") or {},
    )
    return alerts


@output_handler
def main(is_test_run: bool) -> None:
    """Run a test preview or a full ingest cycle and return the alert package."""
    siemplify = SiemplifyConnectorExecution()
    siemplify.script_name = CONNECTOR_NAME
    alerts: list[AlertInfo] = []
    try:
        if is_test_run:
            with _mute_siemplify_logs(siemplify):
                params = _read_params(siemplify)
                params["is_test_run"] = True
                alerts, summary = _run_test_connection(siemplify, params)
            _clear_captured_output(siemplify)
            siemplify.LOGGER.info(summary)
        else:
            params = _read_params(siemplify)
            params["is_test_run"] = False
            alerts = _run_ingest(siemplify, params)
    except Exception as error:
        message = format_user_facing_error(error)
        if is_test_run:
            _clear_captured_output(siemplify)
            siemplify.LOGGER.error(message)
        else:
            siemplify.LOGGER.error(message)
    siemplify.return_package(alerts)


if __name__ == "__main__":
    is_test_run = not (len(sys.argv) < 2 or sys.argv[1] == "True")
    main(is_test_run)
