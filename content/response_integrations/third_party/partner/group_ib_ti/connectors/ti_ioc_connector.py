"""TI IoC Connector: Group-IB `ioc/primary` indicators as events a playbook can act on.

Replaces the retired `TI IoC IP Connector` / `TI IoC Hash Connector`.
It is the fallback for tenants without Group-IB SIEM ingestion: an IoC is not a
case to investigate but input to a playbook that pushes it to a blocklist, so the shape is one
alert **per portion** (<= 100 records, one event per indicator) grouped per IoC type per UTC day
through ``source_grouping_identifier``, with the case priority taken from the highest score.

Filters: `IoC type` selects ``q=type:network`` (IP, domain, URL elements), ``q=type:file`` (hashes) or ``all`` (no
type filter; each portion is split by the record's own ``type`` into up to two alerts built and grouped exactly as the
single-type instances build them). `Minimum risk score`, when set, is sent server-side as ``risk_score=N`` (record kept
when its highest element scores >= N) **and** applied per scored element here; blank means no filter. `Include
unscored IoCs` keeps elements without a score (``risk_level`` = Unknown) with or without a threshold: a record the
server returns for one high-scored element can hold unscored ones, kept when the switch is on, dropped when off.
Cursor, bounds and Verify SSL work as in the TI Collection Connector; ``apply_hunting_rules`` is
a no-op on this collection and is not offered.
"""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timezone
from typing import Any

from soar_sdk.SiemplifyConnectorsDataModel import AlertInfo
from soar_sdk.SiemplifyUtils import output_handler, unix_now

from ..core.case_feeds import PRIORITY_BY_NAME, CollectionProfile, record_time_ms
from ..core.config import Config
from ..core.connector_common import (
    TIME_BUDGET_FRACTION,
    feed_fingerprint,
    int_param,
    required_param,
    run_connector,
    save_feed_state,
    start_failure,
    start_feed,
)
from ..core.errors import CredentialsError, ParameterError, UnexpectedResponseError, classify, schema_drift
from ..core.feed import FeedWalk, risk_score_params
from ..core.ioc_feed import IOC_COLLECTION, IOC_EXPECTED_KEYS, IOC_KINDS, IOC_TYPES, extract_iocs, priority_for_scores
from ..core.utils_manager import GIBConnector

# Only the time paths are used from this profile.
IOC_PROFILE = CollectionProfile(IOC_COLLECTION, "Group-IB IoCs", "id", ("dateLastSeen", "dateFirstSeen"), ("id",))


@output_handler
def main() -> None:
    run_connector(Config.GC_IOC_CONNECTOR_SCRIPT_NAME, _run)


def _run(siemplify: Any) -> tuple[list[Any], Any]:
    """One run: the alerts and the call that stores the feed position (``core.connector_common.run_connector``)."""
    started = time.monotonic()

    ioc_type = (required_param(siemplify, "IoC type") or "").strip().lower()
    if ioc_type not in IOC_TYPES:
        raise ParameterError("IoC type {!r} is not one of: {}".format(ioc_type, ", ".join(IOC_TYPES)))
    min_score_raw = siemplify.extract_connector_param(param_name="Minimum risk score", print_value=True)
    min_score = _parse_min_score(min_score_raw)
    include_unscored = siemplify.extract_connector_param(
        param_name="Include unscored IoCs", default_value=True, input_type=bool, print_value=True
    )
    start_date = (siemplify.extract_connector_param(param_name="Start date", print_value=True) or "").strip() or None
    max_records = int_param(siemplify, "Max records per run", Config.IOC_CONNECTOR_MAX_RECORDS_PER_RUN)
    python_timeout = int_param(siemplify, "PythonProcessTimeout", 630, print_value=False)
    if max_records < 1:
        raise ParameterError(
            "Max records per run must be at least 1, got {}".format(max_records)
        )  # never a limit=0 request
    deadline = started + TIME_BUDGET_FRACTION * python_timeout
    if min_score is not None and include_unscored:
        siemplify.LOGGER.info(
            "Minimum risk score is set and Include unscored IoCs is on: indicators without a score on the records "
            "the API returns are kept (risk_level Unknown); turn the switch off to receive scored indicators only"
        )

    creds = (
        siemplify.extract_connector_param(param_name="API login", print_value=False),
        siemplify.extract_connector_param(param_name="API key", print_value=False),
        siemplify.extract_connector_param(param_name="API URL", print_value=False),
    )
    verify_ssl = siemplify.extract_connector_param(
        param_name="Verify SSL", default_value=True, input_type=bool, print_value=True
    )
    poller = GIBConnector(siemplify).init_action_poller(creds=creds, verify_ssl=verify_ssl)
    poller.set_deadline(deadline)  # no retry past the run's budget
    # Server-side pre-filter, on the walk's own pages only (ciaops 3.4.0 has the field; the library's first-run
    # read-back of one record is not a feed page and carries no filter).
    score_filter = risk_score_params(min_score)
    fingerprint = feed_fingerprint({"collection": IOC_COLLECTION, "ioc_type": ioc_type})

    try:
        # An `IoC type` change resumes the stored position without backfill: one seqUpdate space, a `q` filter.
        start = start_feed(siemplify, poller, IOC_COLLECTION, start_date, fingerprint, on_change="resume")
    except Exception as exc:  # noqa: BLE001 - classified; unknown errors propagate
        raise start_failure(exc) or exc from exc
    siemplify.LOGGER.info("Polling {} ({}) from seqUpdate {}".format(IOC_COLLECTION, ioc_type, start.cursor))

    walk = FeedWalk(
        poller,
        IOC_COLLECTION,
        start.cursor,
        limit=min(max_records, Config.CONNECTOR_PORTION_LIMIT),
        query=IOC_TYPES[ioc_type],
        boundary_ids=start.boundary_ids,
        log=siemplify.LOGGER,
        extra_params=score_filter,
    )
    # One list per portion: each portion becomes one alert (two with `all`: one per kind).
    portions, last_cursor, failure = _drain_portions(iter(walk), max_records, deadline)
    if failure is not None:
        if not portions or isinstance(failure, CredentialsError):
            # Nothing to keep, or a failure that will repeat every cycle: the run fails with its
            # reason in the log instead of ending green with zero alerts.
            raise failure
        siemplify.LOGGER.error(
            "{} after {} portions: {}".format(type(failure).__name__, len(portions), failure.user_message)
        )

    split = [(cursor, _by_kind(records, ioc_type)) for cursor, records in portions]
    unknown = [value for _, (_, odd) in split for value in odd]
    if ioc_type == "all" and unknown:
        known = sum(len(recs) for _, (kinds, _) in split for recs in kinds.values())
        siemplify.LOGGER.warn(
            "{}: {} record(s) with a type other than network or file were not ingested; types: {}".format(
                IOC_COLLECTION, len(unknown), _describe_types(unknown)
            )
        )
        if not known:
            # A renamed or re-cased vocabulary must not become green runs with zero alerts that move the cursor.
            raise UnexpectedResponseError(
                "{} answered {} record(s) and none had type network or file ({}); nothing was ingested and the stored "
                "position is kept".format(IOC_COLLECTION, len(unknown), _describe_types(unknown))
            )
    for kind in IOC_KINDS:
        first = next((recs[0] for _, (kinds, _) in split for k, recs in kinds.items() if k == kind and recs), None)
        if first is not None:
            new_keys, missing_keys = schema_drift(IOC_EXPECTED_KEYS[kind], first)
            if new_keys or missing_keys:
                siemplify.LOGGER.warn(
                    "Schema drift on {} ({}): new keys {}, missing keys {}".format(
                        IOC_COLLECTION, kind, new_keys, missing_keys
                    )
                )

    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    alerts = []
    used_ids: dict[str, int] = {}
    total_records = total_events = 0
    for portion_cursor, (kinds, odd) in split:
        total_records += sum(len(recs) for recs in kinds.values()) + len(odd)
        for kind, records in kinds.items():
            alert = build_alert(siemplify, kind, portion_cursor, records, day, min_score, include_unscored)
            if alert is not None:
                # Two portions can end at one feed position (a group read over a doubled page): the second alert
                # gets an ordinal so the ids stay distinct; grouping is unchanged.
                if start.boundary_ids and portion_cursor == start.cursor:
                    # The run resumed inside a group at the stored position and this portion ends there again: the
                    # previous run's alert carried the same position. A short hash of the portion's first record id
                    # keeps the ids distinct across runs; grouping is unchanged.
                    alert.display_id = "{}:{}".format(alert.display_id, _id_tag(records))
                    alert.ticket_id = alert.display_id
                seen_before = used_ids.get(alert.display_id, 0)
                used_ids[alert.display_id] = seen_before + 1
                if seen_before:
                    alert.display_id = "{}:{}".format(alert.display_id, seen_before + 1)
                    alert.ticket_id = alert.display_id
                total_events += len(alert.events)
                alerts.append(alert)

    siemplify.LOGGER.info(
        "Returning {} alerts with {} IoC events from {} records".format(len(alerts), total_events, total_records)
    )
    return alerts, lambda: save_feed_state(siemplify, start, last_cursor, walk.boundary_ids, fingerprint)


UNKNOWN_TYPES_LOGGED = 5


def _id_tag(records: list[Any]) -> str:
    """Eight hex characters of the sha256 of the portion's first record id - stable, and no record value in the id."""
    first = next((r.get("id") for r in records if isinstance(r, dict) and r.get("id") is not None), "")
    return hashlib.sha256(str(first).encode("utf-8")).hexdigest()[:8]


UNKNOWN_TYPE_CHARS = 32


def _kind_of(record: dict[str, Any]) -> str | None:
    value = record.get("type") if isinstance(record, dict) else None
    return value.strip().lower() if isinstance(value, str) else None


def _by_kind(records: list[Any], ioc_type: str) -> tuple[dict[str, list[Any]], list[Any]]:
    """``({kind: records}, [the type values of records of no known kind])`` - one kind for a single-type instance (its
    records are built as that kind), both kinds with ``all`` (the record's ``type``, case-insensitive)."""
    if ioc_type != "all":
        return {ioc_type: list(records)}, []
    kinds: dict[str, list[Any]] = {}
    odd: list[Any] = []
    for record in records:
        kind = _kind_of(record)
        if kind in IOC_KINDS:
            kinds.setdefault(kind, []).append(record)
        else:
            odd.append(record.get("type") if isinstance(record, dict) else record)
    return {k: kinds[k] for k in IOC_KINDS if k in kinds}, odd


def _describe_types(values: list[Any]) -> str:
    """At most five distinct type values, each cut to 32 characters; a non-string named by its type (never a value)."""
    shown: list[str] = []
    for value in values:
        text = repr(value[:UNKNOWN_TYPE_CHARS]) if isinstance(value, str) else "<{}>".format(type(value).__name__)
        if text not in shown:
            shown.append(text)
    more = len({repr(v) if isinstance(v, str) else type(v).__name__ for v in values}) - len(
        shown[:UNKNOWN_TYPES_LOGGED]
    )
    return ", ".join(shown[:UNKNOWN_TYPES_LOGGED]) + (" and {} more".format(more) if more > 0 else "")


def _parse_min_score(raw: Any) -> int | None:
    if raw in (None, ""):
        return None
    try:
        value = int(str(raw).strip())
    except ValueError:
        raise ParameterError("Minimum risk score must be a whole number 0-100 or empty, got {!r}".format(raw)) from None
    if not 0 <= value <= 100:
        raise ParameterError("Minimum risk score must be between 0 and 100, got {}".format(value))
    return value


def _drain_portions(generator: Any, max_records: int, deadline: float) -> tuple[list[Any], Any, Any]:
    """``([(portion_cursor, records), ...], last_cursor, failure)`` with the bounds of core.feed.drain.

    ``failure`` is the classified API error that stopped the drain early (``None`` when it ended
    normally); the portions consumed before it are complete and ``last_cursor`` covers exactly them.
    """
    portions: list[Any] = []
    last_cursor = None
    count = 0
    try:
        for portion in generator:
            records = portion.raw_dict.get("items") or []
            portions.append((portion.sequpdate, records))
            last_cursor = portion.sequpdate
            count += len(records)
            if count >= max_records or time.monotonic() >= deadline:
                break
    except Exception as exc:  # noqa: BLE001 - classified; unknown errors propagate
        failure = classify(exc)
        if failure is None:
            raise
        return portions, last_cursor, failure
    return portions, last_cursor, None


def build_alert(
    siemplify: Any,
    ioc_type: str,
    portion_cursor: Any,
    records: list[dict[str, Any]],
    day: Any,
    min_score: int | None,
    include_unscored: bool,
) -> AlertInfo | None:
    seen: set[str] = set()
    events = []
    for record in records:
        for event in extract_iocs(record, ioc_type, min_score=min_score, include_unscored=include_unscored):
            key = "{}:{}".format(event["ioc_type"], event["ioc"])
            if key in seen:
                continue
            seen.add(key)
            event_time = record_time_ms(IOC_PROFILE, record, unix_now())
            event.update({
                "StartTime": event_time,
                "EndTime": event_time,
                "event_type": IOC_COLLECTION,
                "device_product": Config.GC_ALERT_PRODUCT,
                "collection": IOC_COLLECTION,
            })
            events.append(event)
    if not events:
        return None

    alert = AlertInfo()
    alert.display_id = "{}:{}:{}".format(IOC_COLLECTION, ioc_type, portion_cursor)
    alert.ticket_id = alert.display_id
    alert.source_grouping_identifier = "{}:{}:{}".format(IOC_COLLECTION, ioc_type, day)
    alert.name = "Group-IB IoCs ({}): {} indicators".format(ioc_type, len(events))
    alert.rule_generator = "{} {}: {} {}".format(Config.GC_RULE_GENERATOR_PREFIX, IOC_COLLECTION, ioc_type, day)
    alert.start_time = min(e["StartTime"] for e in events)
    alert.end_time = max(e["EndTime"] for e in events)
    alert.priority = priority_for_scores([e["risk_score"] for e in events], PRIORITY_BY_NAME["Informative"])
    alert.device_vendor = Config.GC_ALERT_VENDOR
    alert.device_product = Config.GC_ALERT_PRODUCT
    alert.environment = siemplify.context.connector_info.environment
    alert.events = events
    return alert


if __name__ == "__main__":
    main()
