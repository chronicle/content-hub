"""Build SOAR AlertInfo packages from Vega signals (incident-linked alerts)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from soar_sdk.SiemplifyConnectorsDataModel import AlertInfo
    from TIPCommon.types import SingleJson

from .alert_event_mapping import (
    build_signal_summary_event_dict,
    build_vega_alert_event_dict,
)
from .constants import (
    CASE_DESCRIPTION_MAX_CHARS,
    DEVICE_PRODUCT,
    ENTITY_TYPE_ALERT,
    MAX_EVENTS_PER_ALERT_DEFAULT,
    PRIORITY_NAMES,
    SOAR_ALERT_TYPE_ALERT,
    VENDOR_NAME,
)
from .mapping import (
    alert_priority,
    incident_grouping_id,
    normalize_alert_event,
    record_display_id,
    record_id,
    record_name,
    record_severity,
    related_incident_ids,
    signal_alert_name,
    signal_ticket_id,
    soar_meta,
)
from .utils import parse_iso_timestamp, web_link, write_log


def _source_url(link: str) -> str:
    """The link as SecOps can show it.

    SecOps builds an alert's source link by appending its own path
    (``/alert?alertId=...``) to this value. After a ``#`` that addition is a
    fragment, and the link still opens the incident or signal in Vega.
    """
    return f"{link}#" if link and "#" not in link else link


def _signal_link(record: SingleJson, incident_link: str) -> str:
    """Absolute link to the signal. Vega returns a path for signals and a full URL for incidents."""
    link = str(record.get("link") or record.get("href") or "").strip()
    if not link.startswith("/") or link.startswith("//"):
        return web_link(link)
    origin = web_link(incident_link)
    return f"{urlsplit(origin).scheme}://{urlsplit(origin).netloc}{link}" if origin else ""


def _also_in_incidents(record: SingleJson, current_incident_id: str) -> str:
    others = [
        incident_id
        for incident_id in related_incident_ids(record)
        if incident_id and incident_id != current_incident_id
    ]
    return ",".join(others)


_DETECTION_SOURCE_LABELS = {"custom": "Vega detection", "builtin": "Security product", "agent": "Vega agent"}


def _detection_source_label(value: object) -> str:
    raw = str(value or "").strip()
    return _DETECTION_SOURCE_LABELS.get(raw.casefold(), raw)


def _mitre_list(value: object, key: str) -> str:
    items = value.get(key) if isinstance(value, dict) else None
    return ", ".join(str(item).strip() for item in items or [] if str(item).strip())


def _mitre_text(value: object) -> str:
    if value in (None, "", [], {}):
        return ""
    if isinstance(value, str):
        return value.strip()
    try:
        return json.dumps(value, default=str)
    except Exception:
        return str(value)


# Reject epoch-0 / 1970 timestamps and values that are not real event times.
_MIN_VALID_EVENT_MS = 946684800000  # 2000-01-01
_MAX_VALID_EVENT_MS = 4102444800000  # 2100-01-01


def _coerce_unix_ms(raw: object) -> int | None:
    if raw in (None, "", 0, "0"):
        return None
    value = None
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        value = float(raw)
    else:
        text = str(raw).strip()
        if not text or text in {"0", "0.0"}:
            return None
        if text.isdigit() or (text.replace(".", "", 1).isdigit() and text.count(".") < 2):
            value = float(text)
        else:
            parsed = parse_iso_timestamp(text)
            if parsed is None:
                return None
            millis = int(parsed.timestamp() * 1000)
            if millis < _MIN_VALID_EVENT_MS or millis > _MAX_VALID_EVENT_MS:
                return None
            return millis
    if value is None or value <= 0:
        return None
    if value < 1e12:
        value *= 1000
    millis = int(value)
    if millis < _MIN_VALID_EVENT_MS or millis > _MAX_VALID_EVENT_MS:
        return None
    return millis


def _field_ms(record: SingleJson, *keys: str) -> int | None:
    if not isinstance(record, dict):
        return None
    for key in keys:
        coerced = _coerce_unix_ms(record.get(key))
        if coerced is not None:
            return coerced
    return None


def record_start_end(record: SingleJson, fallback: int) -> tuple[int, int]:
    """Incident and alert window: start is createdAt, end is last update."""
    start = _field_ms(record, "createdAt")
    end = _field_ms(record, "lastUpdated", "updatedAt")
    if start is None:
        start = fallback
    if end is None:
        end = start
    return start, end


# Fields that say when an event happened. Other times in a raw event (a
# password age, a token expiry) say nothing about the event's own window.
_EVENT_TIME_FIELDS = frozenset({
    "time",
    "timestamp",
    "eventtime",
    "eventtimestamp",
    "starttime",
    "endtime",
    "timegenerated",
    "datetime",
})


def _time_values(payload: SingleJson) -> list[int]:
    found: list[int] = []
    if not isinstance(payload, dict):
        return found
    for key, value in payload.items():
        if isinstance(value, dict):
            found.extend(_time_values(value))
            continue
        if "".join(char for char in str(key).lower() if char.isalnum()) not in _EVENT_TIME_FIELDS:
            continue
        coerced = _coerce_unix_ms(value)
        if coerced is not None:
            found.append(coerced)
    return found


def event_start_end(payload: SingleJson, parent_start: int, parent_end: int) -> tuple[int, int]:
    times = _time_values(payload if isinstance(payload, dict) else {})
    if not times:
        return parent_start, parent_end
    return min(times), max(times)


def _attach_vega_alert_events(
    alert: object,
    record: SingleJson,
    parent_start: int,
    parent_end: int,
    max_events: int,
    logger_instance: object = None,
) -> None:
    """Attach the signal's raw Vega events as SecOps events.

    SecOps builds a case's entities from events, and an alert without any
    event shows nothing to investigate, so a signal that comes without raw
    events gets one event that describes the signal itself.
    """
    identifier = record_id(record, ENTITY_TYPE_ALERT)
    cap = max(0, int(max_events))
    raw_events = list(record.get("alert_events") or [])
    child_events = raw_events[:cap]
    if not child_events:
        alert.events.append(build_signal_summary_event_dict(record, parent_start, parent_end))
        return
    if len(raw_events) > cap:
        write_log(
            logger_instance,
            "info",
            "Vega signal %s has %s raw events; attaching the first %s (Max Events in Alert).",
            identifier,
            len(raw_events),
            cap,
        )
    for index, vega_event in enumerate(child_events):
        payload = vega_event if isinstance(vega_event, dict) else {}
        normalized = normalize_alert_event(payload) if payload else {}
        child_start, child_end = event_start_end(normalized, parent_start, parent_end)
        child = build_vega_alert_event_dict(record, vega_event, child_start, child_end, index)
        alert.events.append(child)


# SecOps keeps 250 characters of an alert's rule generator.
_RULE_GENERATOR_MAX_CHARS = 250


def _joined(values: object) -> str:
    """A list of names as one field value, in their order, each once."""
    if isinstance(values, str):
        values = [values]
    return ", ".join(dict.fromkeys(str(item).strip() for item in values or [] if str(item or "").strip()))


def create_alerts(
    records: list[tuple[str, SingleJson]],
    siemplify: object,
    logger_instance: object = None,
    max_events_in_alert: int = MAX_EVENTS_PER_ALERT_DEFAULT,
) -> list[AlertInfo]:
    """Turn the pipeline's records into SOAR AlertInfo packages: one alert per signal.

    All alerts of an incident share the grouping identifier ``Vega:incident:<id>``,
    which is what makes one incident one SecOps case. Each alert carries the
    priority Vega gives the incident, because SecOps sets a case to the
    highest priority among its alerts. The signal's own severity is in the
    alert's fields. An alert's events are the signal's own raw events and
    nothing else.
    """
    from soar_sdk.SiemplifyConnectorsDataModel import AlertInfo
    from soar_sdk.SiemplifyUtils import unix_now

    if not records:
        return []
    current_time = unix_now()
    environment = ""
    try:
        environment = siemplify.context.connector_info.environment
    except Exception:
        environment = ""
    packages = []
    max_events = max(0, int(max_events_in_alert))
    for entity_type, record in records:
        if entity_type != ENTITY_TYPE_ALERT:
            continue
        identifier = record_id(record, entity_type)
        if not identifier:
            continue
        meta = soar_meta(record)
        start_time, end_time = record_start_end(record, current_time)
        severity = record_severity(record)
        incident_id = str(meta.get("incident_id") or "").strip()
        if not incident_id:
            continue
        ticket_id = signal_ticket_id(incident_id, identifier)
        grouping_id = incident_grouping_id(str(meta.get("grouping_incident_id") or incident_id))
        rank = int(meta.get("signal_rank") or 1)
        signal_name = record_name(record)
        incident_display_id = str(meta.get("incident_display_id") or "").strip()
        incident_name = str(meta.get("incident_name") or "").strip()
        case_title = str(meta.get("case_title") or "").strip() or (
            f"{incident_display_id} - {incident_name}".strip(" -") or signal_name
        )
        case_description = str(meta.get("case_description") or "").strip()
        incident_link = str(meta.get("incident_link") or "").strip()
        signal_href = _signal_link(record if isinstance(record, dict) else {}, incident_link)
        signal_id = record_display_id(record, ENTITY_TYPE_ALERT) or identifier
        mitre = record.get("mitre") if isinstance(record, dict) else None
        native = record.get("nativeDetails") if isinstance(record.get("nativeDetails"), dict) else {}
        # SecOps gives a case its highest alert's priority, so every alert carries the case's: Vega's verdict and
        # the incident's severity. The signal's own severity is the alert's Severity field.
        priority = meta.get("case_priority")
        priority = alert_priority(severity) if priority is None else int(priority)
        lead = bool(meta.get("first_signal_of_incident"))
        alert = AlertInfo()
        alert.display_id = ticket_id
        alert.ticket_id = ticket_id
        # The detection that raised the signal: SecOps shows it as the alert's detection rule and playbooks
        # trigger on it (Alert Type). SecOps names a new case after it too; the Sync Cases job gives the case
        # the incident's title on its first pass.
        alert.rule_generator = (str(record.get("name") or "").strip() or case_title)[:_RULE_GENERATOR_MAX_CHARS]
        alert.device_event_class_id = ticket_id
        alert.name = signal_alert_name(record)
        alert.device_vendor = VENDOR_NAME
        alert.device_product = DEVICE_PRODUCT
        alert.source_grouping_identifier = grouping_id
        alert.source_system_url = _source_url(signal_href)
        alert.source_rule_identifier = str(record.get("detectionId") or "").strip() or None
        alert.environment = environment
        # The alert describes its own signal; the case description, which the Sync Cases job writes, describes the
        # incident. Only a signal without any text of its own borrows the incident's.
        alert.description = str(
            record.get("description")
            or record.get("detectionDescription")
            or native.get("description")
            or case_description
            or signal_name
        )[:CASE_DESCRIPTION_MAX_CHARS]
        alert.start_time = start_time
        alert.end_time = end_time
        alert.priority = priority
        alert.extensions = {
            "alert_type": SOAR_ALERT_TYPE_ALERT,
            "vega_entity_type": SOAR_ALERT_TYPE_ALERT,
            "alert_id": identifier,
            "vega_id": identifier,
            "vega_signal_id": signal_id,
            "vega_signal_severity": severity,
            # Google's own connectors put the source's severity in this field.
            "Severity": severity.capitalize(),
            "vega_case_priority": PRIORITY_NAMES.get(priority, ""),
            "vega_data_sources": _joined(record.get("dataSources")),
            "vega_detection_source": _detection_source_label(record.get("detectionSource")),
            "vega_signal_labels": _joined(
                label.get("name") for label in record.get("labels") or [] if isinstance(label, dict)
            ),
            "vega_signal_link": signal_href,
            "href": signal_href,
            "signal_verdict": str(record.get("verdict") or "").strip(),
            "signal_status": str(record.get("status") or "").strip(),
            "mitre": _mitre_text(mitre),
            "vega_mitre_tactics": _mitre_list(mitre, "mitreTactics"),
            "vega_mitre_techniques": _mitre_list(mitre, "mitreTechniques"),
            "also_in": _also_in_incidents(record if isinstance(record, dict) else {}, incident_id),
            "vega_incident_id": incident_id,
            "vega_incident_display_id": incident_display_id,
            "vega_incident_name": incident_name,
            "vega_incident_severity": str(meta.get("incident_severity") or ""),
            "vega_incident_verdict": str(meta.get("incident_verdict") or ""),
            # The three fields above are the incident as it was when this alert was sent. A playbook that needs the
            # current values calls the Get Incident Details action.
            "vega_investigation_status": str(meta.get("incident_investigation_status") or ""),
            # True on exactly one alert per incident: where case playbooks are not available, an alert playbook
            # that must run once per incident triggers on it.
            "vega_first_signal_of_incident": "true" if lead else "false",
            "vega_signal_rank": rank,
            "vega_total_signals": meta.get("total_signals"),
            "vega_signals_in_case": meta.get("signals_in_case"),
            # How many alerts the connector puts into one case at most: the job reads it to know a full case.
            "vega_case_alert_limit": meta.get("case_alert_limit"),
            "vega_incident_link": incident_link,
            "SourceGroupingIdentifier": grouping_id,
        }
        _attach_vega_alert_events(
            alert,
            record,
            start_time,
            end_time,
            max_events,
            logger_instance,
        )
        packages.append(alert)
    return packages
