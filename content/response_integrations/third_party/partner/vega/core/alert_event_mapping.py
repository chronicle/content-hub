"""Map one Vega alert event onto a SOAR event."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

    from TIPCommon.types import SingleJson

from .constants import (
    DEVICE_PRODUCT,
    ENTITY_TYPE_ALERT,
    SOAR_ALERT_TYPE_ALERT,
    SOAR_ALERT_TYPE_ALERT_EVENT,
    VENDOR_NAME,
)
from .mapping import (
    _ALERT_API_FIELDS,
    _MAX_DETAILS_CHARS,
    _MAX_EXTRA_FIELDS,
    ENTITY_FIELDS,
    _apply_entity_aliases,
    _apply_event_times,
    _apply_label_fields,
    _details_payload,
    _flatten_entities,
    _has_mapped_value,
    _is_skipped_payload_key,
    _map_api_fields,
    _set_mapped,
    _soar_key,
    _soar_value,
    apply_signal_entities,
    normalize_alert_event,
    record_id,
    record_severity,
    soar_meta,
)


def _is_flat_dict(value: SingleJson) -> bool:
    return all(not isinstance(item, (dict, list)) for item in value.values())


def _iter_dynamic_fields(payload: SingleJson) -> Iterator[tuple[str, object]]:
    """Yield API keys/values from getAlertsEvents, flattening one-level dicts."""
    for key, value in payload.items():
        if _is_skipped_payload_key(key):
            continue
        if not _has_mapped_value(value):
            continue
        if isinstance(value, dict) and _is_flat_dict(value):
            for nested_key, nested_value in value.items():
                if _is_skipped_payload_key(nested_key):
                    continue
                if not _has_mapped_value(nested_value):
                    continue
                yield nested_key, nested_value
            continue
        yield key, value


def build_vega_alert_event_dict(
    parent: SingleJson,
    vega_event: object,
    start_time: int,
    end_time: int,
    index: int,
) -> SingleJson:
    """Map one Vega getAlertsEvents result onto a SOAR event for a Vega Alert case.

    Child events must use a unique product_log_id and only string field values.
    Shared IDs or nested/Splunk-style keys cause SecOps to drop them from the case.
    Fields are taken from the API payload as-is; empty values are omitted.
    """
    identifier = record_id(parent, ENTITY_TYPE_ALERT)
    payload = normalize_alert_event(vega_event)
    event_key = f"{identifier}:event:{index}"
    # What the event is, in the source's own words; else the signal it belongs to.
    name = str(
        payload.get("name")
        or payload.get("summary")
        or payload.get("message")
        or payload.get("activity_name")
        or payload.get("eventName")
        or payload.get("event_name")
        or payload.get("eventType")
        or payload.get("type_name")
        or payload.get("class_name")
        or parent.get("name")
        or f"Vega signal event {index + 1}"
    ).strip()[:500]
    meta = soar_meta(parent)
    incident_id = str(meta.get("incident_id") or parent.get("vega_incident_id") or "").strip()
    event = {
        "StartTime": start_time,
        "EndTime": end_time,
        "name": name,
        "device_vendor": VENDOR_NAME,
        "device_product": DEVICE_PRODUCT,
        "product": DEVICE_PRODUCT,
        "event_type": SOAR_ALERT_TYPE_ALERT_EVENT,
        "product_log_id": event_key,
        "vega_id": identifier,
        "event_class_id": event_key,
        "DeviceEventClassID": event_key,
        "Severity": record_severity(parent),
        "vega_entity_type": "Alert Event",
    }
    _set_mapped(event, "vega_alert_id", parent.get("vegaAlertId"))
    _set_mapped(event, "vega_incident_id", incident_id)
    extra = 0
    for key, value in _iter_dynamic_fields(payload):
        if extra >= _MAX_EXTRA_FIELDS:
            break
        safe_key = _soar_key(key)
        if not safe_key or safe_key in event or safe_key in ENTITY_FIELDS or _is_skipped_payload_key(safe_key):
            continue
        event[safe_key] = _soar_value(value)
        extra += 1
    # Related-alert cases are mostly these child events. Copy the parent
    # Vega Alert labels so Default/Events is not an empty `labels` list.
    _apply_label_fields(event, parent, copy_incident_names=True)
    details_payload = {key: value for key, value in payload.items() if _has_mapped_value(value)}
    if details_payload:
        event["details"] = _soar_value(details_payload, limit=_MAX_DETAILS_CHARS)
    event.update(_flatten_entities(payload))
    _apply_entity_aliases(event, payload)
    if index == 0:
        apply_signal_entities(event, parent)
    _apply_event_times(event, start_time, end_time)
    return event


def build_signal_summary_event_dict(signal: SingleJson, start_time: int, end_time: int) -> SingleJson:
    """One SecOps event that describes the Vega signal itself, for a signal that has no raw events."""
    identifier = record_id(signal, ENTITY_TYPE_ALERT)
    meta = soar_meta(signal)
    event = {
        "StartTime": start_time,
        "EndTime": end_time,
        "name": str(signal.get("name") or "Vega signal").strip(),
        "device_vendor": VENDOR_NAME,
        "device_product": DEVICE_PRODUCT,
        "product": DEVICE_PRODUCT,
        "event_type": SOAR_ALERT_TYPE_ALERT,
        "product_log_id": identifier,
        "vega_id": identifier,
        "event_class_id": identifier,
        "DeviceEventClassID": identifier,
        "Severity": record_severity(signal),
        "vega_entity_type": "Alert",
    }
    _set_mapped(event, "vega_incident_id", str(meta.get("incident_id") or "").strip())
    _map_api_fields(event, signal, _ALERT_API_FIELDS)
    _apply_label_fields(event, signal, copy_incident_names=True)
    event["details"] = _details_payload(signal)
    event.update(_flatten_entities(signal))
    apply_signal_entities(event, signal)
    _apply_event_times(event, start_time, end_time)
    return event
