from __future__ import annotations

import dataclasses
import json
import sys
from collections import Counter
from typing import TYPE_CHECKING, Any

from EnvironmentCommon import GetEnvironmentCommonFactory
from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution
from soar_sdk.SiemplifyUtils import output_handler
from TIPCommon.extraction import extract_connector_param

from ..core.Parser import build_alert_from_udm_event
from ..core.spycloud_udm_converter import SpyCloudUdmConverter
from ..core.SpyCloudManager import SpyCloudManager

if TYPE_CHECKING:
    from collections.abc import Callable

    from EnvironmentCommon import EnvironmentHandle
    from soar_sdk.SiemplifyConnectorsDataModel import AlertInfo
    from soar_sdk.SiemplifyLogger import SiemplifyLogger
    from TIPCommon.types import SingleJson

CONNECTOR_NAME = "SpyCloud Enterprise Connector"


def _safe_get(dct: Any, *keys: Any, default: Any = None) -> Any:
    current = dct
    for key in keys:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
        if current is None:
            return default
    return current


COLLECTION_SOURCE_FIELD = "spycloud_collection_source"


def _commit_progress(
    siemplify: SiemplifyConnectorExecution,
    manager: SpyCloudManager,
    checkpoint_until: str | None,
    is_test_run: bool,
) -> None:
    """Advance the publish-date checkpoint and flush deferred modification/Compass progress.

    Call only after a successful return_package (integration guide 9.2). Empty
    cycles commit too: `checkpoint_until` is only set when a mature window was
    actually queried, so leaving it unadvanced would pin `since` while `until`
    keeps growing, adding a 2-hour chunk to every subsequent cycle until the
    connector can no longer finish inside the SecOps timeout.
    """
    if not is_test_run and checkpoint_until:
        checkpoint_ms = manager.checkpoint_manager.iso_to_epoch_ms(checkpoint_until)
        manager.checkpoint_manager.save_checkpoint(checkpoint_ms)
        siemplify.LOGGER.info(f"Saved checkpoint at {checkpoint_until}")
    manager.commit_pending()


def _normalize_collection_sources(value: Any) -> list[str]:
    if value in (None, "", [], {}):
        return ["unknown"]

    if isinstance(value, list):
        sources = []
        for item in value:
            sources.extend(_normalize_collection_sources(item))
        return [source for source in dict.fromkeys(sources) if source]

    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return ["unknown"]

        if stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, list):
                    return _normalize_collection_sources(parsed)
            except Exception:
                pass

        if "," in stripped:
            parts = [part.strip() for part in stripped.split(",") if part.strip()]
            if parts:
                return [source for source in dict.fromkeys(parts) if source]

        return [stripped]

    return [str(value)]


def _collection_source_label(value: Any) -> str:
    sources = _normalize_collection_sources(value)
    if not sources:
        return "unknown"
    return "+".join(sources)


def _format_source_counts(counter: Counter[str]) -> str:
    if not counter:
        return "none"
    return ", ".join(f"{source}={count}" for source, count in sorted(counter.items()))


def _count_sources(
    items: Any,
    source_getter: Callable[[Any], list[str]],
) -> Counter[str]:
    counter: Counter[str] = Counter()
    for item in items or []:
        for source in source_getter(item):
            counter[source] += 1
    return counter


def _get_raw_record_sources(record: Any) -> list[str]:
    if not isinstance(record, dict):
        return ["unknown"]
    return [_collection_source_label(record.get(COLLECTION_SOURCE_FIELD))]


def _get_udm_event_sources(udm_event: Any) -> list[str]:
    extensions = udm_event.get("extensions", {}) if isinstance(udm_event, dict) else {}
    additional = udm_event.get("additional", {}) if isinstance(udm_event, dict) else {}
    if not isinstance(extensions, dict):
        extensions = {}
    if not isinstance(additional, dict):
        additional = {}
    return [
        _collection_source_label(extensions.get(COLLECTION_SOURCE_FIELD) or additional.get(COLLECTION_SOURCE_FIELD))
    ]


def _get_alert_sources(alert: Any) -> list[str]:
    counter: Counter[str] = Counter()
    for event in getattr(alert, "events", []) or []:
        if isinstance(event, dict):
            counter[_collection_source_label(event.get(COLLECTION_SOURCE_FIELD))] += 1
    return list(counter.keys()) or ["unknown"]


def _safe_udm_sample(udm_event: Any) -> dict[str, Any]:
    metadata = udm_event.get("metadata", {}) if isinstance(udm_event, dict) else {}
    security_result = udm_event.get("security_result", {}) if isinstance(udm_event, dict) else {}
    extensions = udm_event.get("extensions", {}) if isinstance(udm_event, dict) else {}
    additional = udm_event.get("additional", {}) if isinstance(udm_event, dict) else {}

    if not isinstance(metadata, dict):
        metadata = {}
    if not isinstance(security_result, dict):
        security_result = {}
    if not isinstance(extensions, dict):
        extensions = {}
    if not isinstance(additional, dict):
        additional = {}

    return {
        "collection_source": _get_udm_event_sources(udm_event),
        "event_type": metadata.get("event_type"),
        "product_event_type": metadata.get("product_event_type"),
        "product_log_id": metadata.get("product_log_id"),
        "source_severity": extensions.get("severity"),
        "soar_severity": security_result.get("severity"),
        "merged_record_count": extensions.get("_merged_record_count") or additional.get("_merged_record_count"),
        "extension_keys": sorted(extensions.keys()),
    }


@dataclasses.dataclass(slots=True, frozen=True)
class _AlertPackaging:
    """How each UDM event is packaged into a SOAR alert."""

    environment_common: EnvironmentHandle
    device_product_field: str | None


def _log_alert_build_sample(
    logger: SiemplifyLogger,
    index: int,
    udm_event: SingleJson,
) -> None:
    """Log the key fields of one UDM event, sampled to keep large cycles fast.

    A busy cycle can produce thousands of events, and logging every one is a
    significant contributor to hitting the connector timeout, so only the first
    10 events and every 500th after that are logged.
    """
    if index > 10 and index % 500 != 0:
        return

    security_result = udm_event.get("security_result", {})
    metadata = udm_event.get("metadata", {})
    additional = udm_event.get("additional", {})
    extensions = udm_event.get("extensions", {})
    logger.info(
        f"Building alert #{index}: "
        f"event_type={metadata.get('event_type')}, "
        f"product_log_id={metadata.get('product_log_id')}, "
        f"collection_source={_get_udm_event_sources(udm_event)}, "
        "merged_record_count="
        f"{extensions.get('_merged_record_count') or additional.get('_merged_record_count')}, "
        f"source_severity={extensions.get('severity')}, "
        "severity_label="
        f"{additional.get('spycloud_severity_label') or extensions.get('spycloud_severity_label')}, "
        f"soar_severity={security_result.get('severity')}, "
        f"risk_score={security_result.get('risk_score')}, "
        f"criticality={security_result.get('criticality')}, "
        f"product_severity={security_result.get('product_severity')}, "
        f"product_priority={security_result.get('product_priority')}"
    )


def _build_alerts_from_udm_events(
    logger: SiemplifyLogger,
    udm_events: list[SingleJson],
    packaging: _AlertPackaging,
) -> list[AlertInfo]:
    """Package each UDM event as a SOAR alert, logging a sample of the events.

    An event that fails to convert is logged with a redacted preview and skipped,
    so one malformed record cannot drop the rest of the cycle. The preview reuses
    ``_safe_udm_sample`` because, with "Include Plaintext Secrets" enabled, the raw
    event's extensions carry plaintext passwords, cookies, and tokens.
    """
    alerts: list[AlertInfo] = []
    for index, udm_event in enumerate(udm_events, start=1):
        try:
            _log_alert_build_sample(logger, index, udm_event)
            alert = build_alert_from_udm_event(
                udm_event,
                environment_common=packaging.environment_common,
                device_product_field=packaging.device_product_field,
            )
            if not alert:
                product_log_id = udm_event.get("metadata", {}).get("product_log_id")
                logger.error(f"Parser returned an empty alert object for product_log_id={product_log_id}")
                continue

            alerts.append(alert)

        except Exception as e:
            try:
                preview = json.dumps(_safe_udm_sample(udm_event), sort_keys=True, default=str)[:2000]
            except Exception:
                preview = str(_safe_udm_sample(udm_event))[:2000]

            logger.error(f"Failed to process UDM event #{index} into alert: {e}. UDM preview: {preview}")

    return alerts


def _read_connector_settings(
    siemplify: SiemplifyConnectorExecution,
) -> tuple[_AlertPackaging, bool]:
    """Read the alert-packaging parameters and the plaintext-secrets switch.

    Returns:
        ``(packaging, include_secrets)``.
    """
    device_product_field = extract_connector_param(
        siemplify,
        param_name="DeviceProductField",
        is_mandatory=False,
        print_value=True,
    )
    environment_field_name = extract_connector_param(
        siemplify,
        param_name="Environment Field Name",
        default_value="",
        input_type=str,
        print_value=True,
    )
    environment_regex_pattern = extract_connector_param(
        siemplify,
        param_name="Environment Regex Pattern",
        input_type=str,
        print_value=True,
    )
    environment_common = GetEnvironmentCommonFactory.create_environment_manager(
        siemplify,
        environment_field_name,
        environment_regex_pattern,
    )

    # When enabled, plaintext passwords and other sensitive breach fields are
    # persisted onto the case events instead of being stripped. This retains
    # secrets permanently in SecOps case storage; it defaults to off and should
    # only be turned on with explicit sign-off.
    include_secrets = extract_connector_param(
        siemplify,
        param_name="Include Plaintext Secrets",
        default_value=False,
        input_type=bool,
        print_value=True,
    )
    if include_secrets:
        siemplify.LOGGER.warn(
            "Include Plaintext Secrets is ENABLED: plaintext passwords and other "
            "sensitive breach fields will be persisted onto case events."
        )

    packaging = _AlertPackaging(
        environment_common=environment_common,
        device_product_field=device_product_field,
    )
    return packaging, include_secrets


def _convert_records(
    siemplify: SiemplifyConnectorExecution,
    manager: SpyCloudManager,
    raw_records: list[SingleJson],
    include_secrets: bool,
) -> list[SingleJson]:
    """Enrich raw records from the breach catalog and convert them to UDM events."""
    # Breach catalog enrichment (integration guide 9.1.2 Option A): a cached,
    # source_id-scoped index. This does NOT download the full global catalog
    # every cycle; it lazily caches only the sources we actually see.
    try:
        breach_catalog_by_id: SingleJson = manager.get_breach_catalog_index(raw_records) or {}
    except Exception as e:
        siemplify.LOGGER.error(f"Breach catalog enrichment failed. Continuing without enrichment. Error: {e}")
        breach_catalog_by_id = {}

    converter = SpyCloudUdmConverter(include_secrets=include_secrets)
    return converter.convert_records(
        records=raw_records,
        breach_catalog_by_id=breach_catalog_by_id,
        merge_endpoint_by_log_id=True,
    )


def _collect_alerts(
    siemplify: SiemplifyConnectorExecution,
    is_test_run: bool,
) -> tuple[SpyCloudManager, list[AlertInfo], str | None]:
    """Run one collection cycle and return ``(manager, alerts, checkpoint_until)``.

    Deliberately does no stdout writing: `main` owns the single `return_package`
    call for the whole execution.
    """
    if is_test_run:
        siemplify.LOGGER.info("***** IDE test run *****")

    manager = SpyCloudManager(siemplify)

    packaging, include_secrets = _read_connector_settings(siemplify)

    if is_test_run:
        manager.main(is_test_run=True)
        return manager, [], None

    raw_records, checkpoint_until = manager.main(is_test_run=False)
    raw_records = raw_records or []

    siemplify.LOGGER.info(f"Fetched {len(raw_records)} raw SpyCloud records")
    siemplify.LOGGER.info(
        "Raw SpyCloud record source counts: "
        f"{_format_source_counts(_count_sources(raw_records, _get_raw_record_sources))}"
    )

    if not raw_records:
        siemplify.LOGGER.info("No SpyCloud records returned for the requested time window")
        # Nothing to deliver, but an empty mature window (publish-date or
        # modification-date) and the Compass daily gate are still valid progress.
        return manager, [], checkpoint_until

    udm_events = _convert_records(siemplify, manager, raw_records, include_secrets)

    siemplify.LOGGER.info(f"Converted {len(udm_events)} UDM events")
    siemplify.LOGGER.info(
        "UDM event source counts after conversion/merge: "
        f"{_format_source_counts(_count_sources(udm_events, _get_udm_event_sources))}"
    )

    if not udm_events:
        siemplify.LOGGER.info("No UDM events were produced from the fetched SpyCloud records")
        return manager, [], checkpoint_until

    alerts = _build_alerts_from_udm_events(siemplify.LOGGER, udm_events, packaging)

    siemplify.LOGGER.info(f"Created {len(alerts)} alerts")
    siemplify.LOGGER.info(
        "Alert source counts after parser packaging: "
        f"{_format_source_counts(_count_sources(alerts, _get_alert_sources))}"
    )

    return manager, alerts, checkpoint_until


@output_handler
def main(is_test_run: bool) -> None:
    """Collect one cycle of SpyCloud alerts, deliver them, then commit progress.

    ``return_package`` is called exactly once per execution. The platform parses the
    connector's entire stdout as a single JSON document, and ``return_package``
    writes that document without a trailing separator; a second call would append a
    second document and make the whole payload unparseable, which the platform
    reports as "returned unexpected output" / "the result of running is empty or
    null" and drops every alert in the cycle.

    When collection failed, or on a test run, nothing is committed, so undelivered
    records are re-fetched next cycle rather than skipped (integration guide 9.2).

    Progress commits happen only after successful delivery, so they run after the
    package is already on stdout and they talk to the SOAR API (``save_timestamp`` /
    ``set_connector_context_property``). A failure there must not escape: the
    package was delivered, so the worst correct outcome is a non-advanced checkpoint
    and a replayed slice next cycle.
    """
    siemplify = SiemplifyConnectorExecution()
    siemplify.script_name = CONNECTOR_NAME

    manager: SpyCloudManager | None = None
    alerts: list[AlertInfo] = []
    checkpoint_until: str | None = None
    collection_succeeded = False

    try:
        manager, alerts, checkpoint_until = _collect_alerts(siemplify, is_test_run)
        collection_succeeded = True
    except Exception as e:
        siemplify.LOGGER.error(f"Connector execution failed: {e}")
        alerts, checkpoint_until = [], None

    siemplify.return_package(alerts)

    if not collection_succeeded or manager is None or is_test_run:
        return

    try:
        _commit_progress(siemplify, manager, checkpoint_until, is_test_run)
    except Exception as e:
        siemplify.LOGGER.error(
            "Alerts were delivered but committing progress failed; the publish-date and modification "
            f"checkpoints stay put and this window replays next cycle. Error: {e}"
        )


if __name__ == "__main__":
    is_test_run = not (len(sys.argv) < 2 or sys.argv[1] == "True")
    main(is_test_run)
