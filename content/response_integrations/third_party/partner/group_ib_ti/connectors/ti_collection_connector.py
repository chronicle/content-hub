"""TI Collection Connector: one case per record of a case-shaped Group-IB TI collection.

Replaces the retired `TI IoC IP Connector` / `TI IoC Hash Connector`.
IoC feeds are not polled from SOAR; they belong to the SIEM half.

Per run:

1. resolve the cursor - the stored ``seqUpdate``, or on the first run the dated cursor
   ``sequence_list`` returns for ``Start date`` scoped to this collection (never ``0``/``1``,
   which would start a full backfill);
2. drain portions from ``<collection>/updated`` at 1 request/s, bounded by ``Max records per
   run`` and by ``PythonProcessTimeout``, with ``apply_hunting_rules=1`` unless switched off (the
   parameter is then omitted, never sent as ``0``);
3. mask every record (core/masking.py) only when ``Mask sensitive data`` is on (default off: the data is
   the customer's own), build one ``AlertInfo`` per record id with the record as its single flattened event - strings
   and the event size capped, the case title always from the masked record - grouped by
   ``source_grouping_identifier`` = record id;
4. persist the cursor of the last consumed portion once, after the loop.

``osi/vulnerability`` is polled too - always through the hunting-rule
view, 25 records a page, a connector-only 32 MiB byte cap, proof-of-concept bodies replaced and lists bounded per
portion;
six optional per-collection server filters (core/connector_filters.py) travel on every request, join the fingerprint
when set, and are named on every event as ``filters_applied``.

Only counts, cursors and ids are logged - and the filters as we formatted them.
"""

from __future__ import annotations

import dataclasses
import time
from typing import Any

from soar_sdk.SiemplifyConnectorsDataModel import AlertInfo
from soar_sdk.SiemplifyUtils import output_handler, unix_now

from ..core.case_feeds import (
    CONNECTOR_COLLECTIONS,
    ENTITY_FIELDS,
    FORUM_COLLECTION,
    PRIORITY_BY_NAME,
    PUBLIC_LEAK_NOTE,  # noqa: F401 - re-exported: the note's text lives in core/case_feeds,
    CollectionProfile,
    cap_event,
    cve_ids,
    flatten_record,
    forum_host,
    forum_post_url,
    priority_for,
    public_leak_note,
    record_id,
    record_summary,
    record_time_ms,
)
from ..core.config import Config
from ..core.connector_common import (
    TIME_BUDGET_FRACTION,
    int_param,
    required_param,
    run_connector,
    save_feed_state,
    start_failure,
    start_feed,
)
from ..core.connector_filters import (
    CONNECTOR_FORCED_SCOPE,
    CONNECTOR_PORTION_LIMITS,
    FILTERS,
    FORCED_SCOPE_INFO,
    AppliedFilters,
    effective_hunting,
    narrowed_line,
    resolve_filters,
    selection,
    selection_fingerprint,
)
from ..core.errors import (
    CredentialsError,
    DrainInterrupted,
    IntegrationError,
    ParameterError,
    schema_drift,
)
from ..core.feed import FEED_LIMITS, FeedWalk, drain, raw_items
from ..core.links import record_description, record_portal_link
from ..core.masking import MASK_DEFAULT, PARAM_MASK, maybe_mask, strip_removed, title_record
from ..core.transport import CONNECTOR_BYTE_CAPS
from ..core.utils_manager import GIBConnector

# Lists longer than this are cut in the event (and the full length recorded as `<key>_count`):
# a git record can carry thousands of files, a card group dozens of events.
EVENT_LIST_LIMIT = 20
# osi/public_leak records weigh MBs each: whatever `Max records per run` says, a run reads at most one
# server page of them (a code cap, logged - the YAML default stays 200 for every other feed).
PUBLIC_LEAK_MAX_RECORDS = FEED_LIMITS["osi/public_leak"]
# Records of these collections weigh up to MBs (osi/vulnerability: `cpeTable` alone can hold thousands of
# entries) - their lists are bounded in the drain extractor, per portion, before anything is buffered for the run.
BOUND_IN_DRAIN = CONNECTOR_FORCED_SCOPE
# Events that carry `cve_ids` for the CVE entity (ontology_mapping.yaml).
CVE_EVENT_COLLECTIONS = frozenset({"osi/vulnerability"})
# Keys that count toward the event cap but are never cut by it - the envelope and the CVE entity list.
EVENT_PROTECTED_KEYS = frozenset({
    "StartTime",
    "EndTime",
    "event_type",
    "device_product",
    "collection",
    "record_id",
    "filters_applied",
    "cve_ids",
})
# A 403 on a collection route is a key problem or a collection the account is not granted.
NOT_GRANTED_TAIL = "; or the collection is not granted to this account (Ping lists the granted collections)."
FILTERS_REFUSED = (
    "Group-IB API refused the request (HTTP 400) with the connector filters {}: check those parameters"
    "; the run stops here and resumes from the saved cursor next time."
)


@output_handler
def main() -> None:
    run_connector(Config.GC_COLLECTION_CONNECTOR_SCRIPT_NAME, _run)


def _run(siemplify: Any) -> tuple[list[Any], Any]:
    """One run: the alerts and the call that stores the feed position (``core.connector_common.run_connector``)."""
    started = time.monotonic()

    collection = required_param(siemplify, "Collection")
    profile = CONNECTOR_COLLECTIONS.get(collection)
    if profile is None:
        raise ParameterError(
            "Collection {!r} is not one this connector polls. Choose one of: {}".format(
                collection, ", ".join(sorted(CONNECTOR_COLLECTIONS))
            )
        )
    apply_hunting_rules = siemplify.extract_connector_param(
        param_name="Apply hunting rules",
        default_value=True,
        input_type=bool,
        print_value=True,
    )
    start_date = (siemplify.extract_connector_param(param_name="Start date", print_value=True) or "").strip() or None
    default_severity = siemplify.extract_connector_param(
        param_name="Default case severity", default_value="Medium", print_value=True
    )
    max_records = int_param(siemplify, "Max records per run", Config.CONNECTOR_MAX_RECORDS_PER_RUN)
    python_timeout = int_param(siemplify, "PythonProcessTimeout", 630, print_value=False)
    mask = siemplify.extract_connector_param(
        param_name=PARAM_MASK, default_value=MASK_DEFAULT, input_type=bool, print_value=False
    )
    siemplify.LOGGER.info("{}: {}".format(PARAM_MASK, "on" if mask else "off"))
    if default_severity not in PRIORITY_BY_NAME:
        raise ParameterError(
            "Default case severity {!r} is not one of {}".format(default_severity, ", ".join(PRIORITY_BY_NAME))
        )
    if max_records < 1:
        raise ParameterError(
            "Max records per run must be at least 1, got {}".format(max_records)
        )  # never a limit=0 request
    if collection == "osi/public_leak" and max_records > PUBLIC_LEAK_MAX_RECORDS:
        siemplify.LOGGER.info(
            "Max records per run {} is capped to {} on osi/public_leak: single records weigh MBs".format(
                max_records, PUBLIC_LEAK_MAX_RECORDS
            )
        )
        max_records = PUBLIC_LEAK_MAX_RECORDS
    default_priority = PRIORITY_BY_NAME[default_severity]
    deadline = started + TIME_BUDGET_FRACTION * python_timeout

    # The six per-collection filters, validated before any request. The text parameters are not printed
    # by the SDK - the log carries our formatted values only.
    values = {
        f.name: siemplify.extract_connector_param(
            param_name=f.param,
            default_value=f.default,
            input_type=bool if f.kind == "bool" else str,
            print_value=f.kind == "bool",
        )
        for f in FILTERS
    }
    applied = resolve_filters(collection, values, siemplify.LOGGER)
    hunting = effective_hunting(collection, apply_hunting_rules)
    if hunting and not apply_hunting_rules:
        siemplify.LOGGER.info(FORCED_SCOPE_INFO.format(collection))  # the global view is never requested
    if applied.text:
        siemplify.LOGGER.info("Connector filters applied: {}".format(applied.text))
    feed_selection = selection(collection, hunting, applied.pairs)
    # The events are built with the run's filters, so `filters_applied` counts against the event cap.
    profile = dataclasses.replace(profile, filters_applied=applied.text)

    creds = (
        siemplify.extract_connector_param(param_name="API login", print_value=False),
        siemplify.extract_connector_param(param_name="API key", print_value=False),
        siemplify.extract_connector_param(param_name="API URL", print_value=False),
    )
    verify_ssl = siemplify.extract_connector_param(
        param_name="Verify SSL", default_value=True, input_type=bool, print_value=True
    )
    poller = GIBConnector(siemplify).init_action_poller(creds=creds, verify_ssl=verify_ssl)
    # No retry starts and no capped body is read past the run's budget: a slow page ends the run with
    # what it has and the cursor saved, instead of the platform killing the process before the save.
    poller.set_deadline(deadline)
    poller.add_byte_caps(CONNECTOR_BYTE_CAPS)  # this poller only - the actions keep RESPONSE_BYTE_CAPS
    # With no filter the fingerprint is the one without filters (no restart on upgrade); the effective hunting value is
    # fingerprinted.
    fingerprint = selection_fingerprint(feed_selection)

    try:
        start = start_feed(
            siemplify,
            poller,
            collection,
            start_date,
            fingerprint,
            narrowed=lambda stored, stored_fp: narrowed_line(stored, stored_fp, feed_selection),
        )
    except Exception as exc:  # noqa: BLE001 - classified; unknown errors propagate
        error = start_failure(exc)
        # sequence_list carries no filter - only the 403 grant tail applies here, never FILTERS_REFUSED.
        raise (explain(error, applied, filters_sent=False) if error is not None else exc) from exc  # a clean message
    siemplify.LOGGER.info("Polling {} from seqUpdate {}".format(collection, start.cursor))

    walk = FeedWalk(
        poller,
        collection,
        start.cursor,
        limit=min(max_records, CONNECTOR_PORTION_LIMITS.get(collection, Config.CONNECTOR_PORTION_LIMIT)),
        query=applied.query,
        apply_hunting_rules=hunting,
        boundary_ids=start.boundary_ids,
        id_of=lambda record: record_id(profile, record),
        log=siemplify.LOGGER,
        extra_params=applied.extra_params,
    )

    def prepare(record: dict[str, Any]) -> Any:
        # With the switch on, every portion is masked as it arrives: no raw record is buffered for the run. PoC
        # bodies become the fixed placeholder after that, whatever the switch; big records' lists are bounded here.
        record = strip_removed(maybe_mask(record, collection, mask), collection)
        return truncate_lists(record, EVENT_LIST_LIMIT) if collection in BOUND_IN_DRAIN else record

    try:
        records, last_cursor = drain(
            iter(walk),
            lambda portion: [prepare(r) for r in raw_items(portion)],
            max_records=max_records,
            deadline=deadline,
        )
    except DrainInterrupted as stopped:
        error = explain(stopped.error, applied)
        if not stopped.records or isinstance(stopped.error, CredentialsError):
            # Nothing to keep, or a failure that will repeat every cycle (revoked grant, bad key):
            # the run fails with its reason in the log instead of ending green with zero alerts.
            raise error from stopped
        # The API failed mid-run (429/5xx after retries, wrong shape, timeout): keep the portions
        # that did arrive, save their cursor below, and let the next run continue from there.
        records, last_cursor = stopped.records, stopped.last_cursor
        siemplify.LOGGER.error(
            "{} after {} records: {}".format(type(stopped.error).__name__, len(records), error.user_message)
        )
    siemplify.LOGGER.info("Fetched {} records from {}, last seqUpdate {}".format(len(records), collection, last_cursor))
    real = [r for r in records if not (isinstance(r, dict) and r.get("oversize_skipped"))]
    if real:
        sample = real[0]
        if collection in BOUND_IN_DRAIN:  # the `<key>_count` keys the drain added are ours, not drift
            sample = {k: v for k, v in sample.items() if not (k.endswith("_count") and k[: -len("_count")] in sample)}
        new_keys, missing_keys = schema_drift(profile.expected_keys | profile.optional_keys, sample)
        missing_keys = [k for k in missing_keys if k not in profile.optional_keys]  # optional, not drift
        if new_keys or missing_keys:
            siemplify.LOGGER.warn(
                "Schema drift on {}: new keys {}, missing keys {}".format(collection, new_keys, missing_keys)
            )

    # Every event of the run - the oversize placeholder's too - names the filters it was read with ("" when none);
    # build_event / build_oversize_alert read them from the profile.
    alerts = build_alerts(siemplify, profile, records, default_priority)

    siemplify.LOGGER.info(
        "Returning {} alerts ({} records, {} duplicates by id dropped)".format(
            len(alerts), len(records), len(records) - len(alerts)
        )
    )
    return alerts, lambda: save_feed_state(
        siemplify, start, last_cursor, walk.boundary_ids, fingerprint, selection=feed_selection
    )


def explain(error: IntegrationError, applied: AppliedFilters, *, filters_sent: bool = True) -> IntegrationError:
    """A 403 also names the missing grant; a 400 on a request that carried filters (``filters_sent``: the
    /updated walk, not sequence_list) names those filters - our own names and values, never the server's text
    (its 400 carries an Elasticsearch envelope). Anything else unchanged."""
    if error.status == 403 and not getattr(
        error, "names_grant", False
    ):  # the start-cursor refusal names the grant itself
        return type(error)(
            str(error).rstrip(".") + NOT_GRANTED_TAIL, status=error.status, cause=error.cause, transport=error.transport
        )
    if error.status == 400 and applied.text and filters_sent:
        return IntegrationError(FILTERS_REFUSED.format(applied.text), status=400, cause=error.cause)
    return error


def build_alerts(siemplify: Any, profile: CollectionProfile, records: list[Any], default_priority: int) -> list[Any]:
    """One ``AlertInfo`` per distinct record id, in feed order."""
    alerts: list[Any] = []
    seen: set[str] = set()
    for raw in records:
        if isinstance(raw, dict) and raw.get("oversize_skipped"):
            alerts.append(build_oversize_alert(siemplify, profile, raw, default_priority))
            continue
        rid = record_id(profile, raw)
        if rid is None:
            siemplify.LOGGER.warn("Skipping a {} record without an id".format(profile.collection))
            continue
        if rid in seen:
            continue
        seen.add(rid)
        try:
            alerts.append(build_alert(siemplify, profile, raw, rid, default_priority))
        except Exception as e:  # noqa: BLE001 - one bad record must not lose the run
            # The class and the id only: an exception text can carry field values (the IMC connector's rule).
            siemplify.LOGGER.error(
                "Failed to build an alert for {} {} ({})".format(profile.collection, rid, type(e).__name__)
            )
    return alerts


def build_alert(
    siemplify: Any, profile: CollectionProfile, record: dict[str, Any], rid: str, default_priority: int
) -> AlertInfo:
    """``record`` is as the switch left it (the drain's extractor masks it per portion when the switch is on)."""
    now = unix_now()
    event_time = record_time_ms(profile, record, now)
    # The title is built from the masked record whatever the switch says: case queues, notifications and rule
    # generator triggers show a card as BIN + last 4, the event and the entity carry it as delivered.
    summary = record_summary(profile, title_record(record, profile.collection))
    version = record.get("seqUpdate")

    alert = AlertInfo()
    alert.display_id = "{}:{}:{}".format(profile.collection, rid, version if version is not None else now)
    alert.ticket_id = rid
    alert.source_grouping_identifier = rid
    alert.name = "{}: {}".format(profile.label, summary)
    alert.rule_generator = "{} {}: {}".format(Config.GC_RULE_GENERATOR_PREFIX, profile.collection, summary)
    alert.start_time = event_time
    alert.end_time = event_time
    alert.priority = priority_for(record, default_priority)
    alert.device_vendor = Config.GC_ALERT_VENDOR
    alert.device_product = Config.GC_ALERT_PRODUCT
    alert.environment = siemplify.context.connector_info.environment
    # Which Group-IB item this is, and where to open it - from the collection, the id and a checked link only.
    link = record_portal_link(profile.collection, record, rid)
    alert.source_system_url = link
    alert.description = record_description(profile.collection, rid, link)
    alert.events = [build_event(profile, record, rid, event_time)]
    return alert


def build_oversize_alert(
    siemplify: Any, profile: CollectionProfile, stub: dict[str, Any], default_priority: int
) -> AlertInfo:
    """The placeholder for one record larger than the transport's byte cap: the record itself was never
    read, so the alert carries its feed position and the note - never a value."""
    now = unix_now()
    position = stub.get("seqUpdate")
    alert = AlertInfo()
    alert.display_id = "{}:oversize:{}".format(profile.collection, position)
    alert.ticket_id = alert.display_id
    alert.source_grouping_identifier = alert.display_id
    alert.name = "{}: a record was skipped ({})".format(profile.label, stub.get("note"))
    alert.rule_generator = "{} {}: oversize record skipped".format(Config.GC_RULE_GENERATOR_PREFIX, profile.collection)
    alert.start_time = now
    alert.end_time = now
    alert.priority = default_priority
    alert.device_vendor = Config.GC_ALERT_VENDOR
    alert.device_product = Config.GC_ALERT_PRODUCT
    alert.environment = siemplify.context.connector_info.environment
    alert.description = "Group-IB TI {}: a record at feed position {} was skipped".format(profile.collection, position)
    alert.events = [
        {
            "StartTime": now,
            "EndTime": now,
            "event_type": profile.collection,
            "device_product": Config.GC_ALERT_PRODUCT,
            "collection": profile.collection,
            "record_id": None,
            "seqUpdate": position,
            "note": stub.get("note"),
            "filters_applied": profile.filters_applied,  # an envelope key
        }
    ]
    return alert


def build_event(profile: CollectionProfile, record: dict[str, Any], rid: str, event_time: int) -> dict[str, Any]:
    """The record, lists bounded, flattened to the ``a_b_1_c`` keys the ontology maps (``flatten_record``: a missing
    value is an empty field, ``false`` and ``0`` stay), strings and size capped. Every field an ontology row reads is
    in the event, empty when the record has no value; a forum post also carries its whole address and host. The
    envelope keys, ``filters_applied`` and ``cve_ids`` are in the event before ``cap_event`` and never cut by it;
    ``data_note`` is the only key added after ``cap_event``."""
    bounded = truncate_lists(record, EVENT_LIST_LIMIT)
    flat = flatten_record(bounded)
    flat.update({
        "StartTime": event_time,
        "EndTime": event_time,
        "event_type": profile.collection,
        "device_product": Config.GC_ALERT_PRODUCT,
        "collection": profile.collection,
        "record_id": rid,
        "filters_applied": profile.filters_applied,  # an envelope key ("" when none)
    })
    if profile.collection in CVE_EVENT_COLLECTIONS:
        flat["cve_ids"] = cve_ids(record)  # "" when none; the ontology maps it to the CVE entity (delimiter ",")
    if profile.collection == FORUM_COLLECTION:
        # The feed's `url` is relative to its `domain`, a base address: the entities are made from the whole
        # address and the host. Both stay in the event as sent.
        flat["post_url"] = forum_post_url(record)
        flat["forum_host"] = forum_host(record)
    for field in ENTITY_FIELDS.get(profile.collection, ()):
        flat.setdefault(field, "")  # e.g. the leaf of an object the record holds as null
    # The envelope, filters_applied and cve_ids are in the event before the cap, so the whole event fits it;
    # they count toward it but are never cut. data_note is the only key added after cap_event.
    # cve_ids is ours only where the envelope wrote it; elsewhere a flattened `cve.ids` is
    # record content and is capped like any other string.
    protected = (
        EVENT_PROTECTED_KEYS if profile.collection in CVE_EVENT_COLLECTIONS else EVENT_PROTECTED_KEYS - {"cve_ids"}
    )
    event = cap_event(flat, protected=protected)
    note = public_leak_note(profile.collection, record)
    if note:
        event["data_note"] = note
    return event


def truncate_lists(node: Any, limit: int) -> Any:
    """Copy ``node`` with every list cut to ``limit`` items; the full length lands in ``<key>_count``."""
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            if isinstance(value, list) and len(value) > limit:
                out[key] = [truncate_lists(v, limit) for v in value[:limit]]
                out["{}_count".format(key)] = len(value)
            else:
                out[key] = truncate_lists(value, limit)
        return out
    if isinstance(node, list):
        return [truncate_lists(v, limit) for v in node]
    return node


if __name__ == "__main__":
    main()
