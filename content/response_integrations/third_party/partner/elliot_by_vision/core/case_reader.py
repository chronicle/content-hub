"""Reads the current case from the SOAR SDK into plain data for the snapshot and the change gate."""

from __future__ import annotations

from typing import Any

from soar_sdk.SiemplifyAction import SiemplifyAction
from TIPCommon.types import SingleJson

from .snapshot import CaseView

EVENT_ATTRIBUTES = (
    "name",
    "event_id",
    "description",
    "device_product",
    "device_vendor",
    "start_time",
    "end_time",
)


def read_case(soar: SiemplifyAction) -> CaseView:
    """Read the case, its alerts, events and entities from the SDK into plain data."""
    case = soar.case
    alerts = list(getattr(case, "alerts", None) or [])
    if not alerts and soar.current_alert is not None:
        alerts = [soar.current_alert]
    return CaseView(
        case_id=str(soar.case_id or getattr(case, "identifier", "") or ""),
        title=str(getattr(case, "title", "") or ""),
        priority=getattr(case, "priority", None),
        stage=str(getattr(case, "stage", "") or ""),
        environment=str(getattr(case, "environment", "") or ""),
        alerts=[_alert(a) for a in alerts],
    )


def _alert(alert: Any) -> SingleJson:
    return {
        "identifier": getattr(alert, "identifier", None),
        "name": getattr(alert, "name", None),
        "rule_generator": getattr(alert, "rule_generator", None),
        "product": getattr(alert, "reporting_product", None),
        "vendor": getattr(alert, "reporting_vendor", None),
        "severity": getattr(alert, "severity", None),
        "description": getattr(alert, "description", None),
        "external_id": getattr(alert, "external_id", None),
        "start_time": _time(getattr(alert, "start_time", None)),
        "end_time": _time(getattr(alert, "end_time", None)),
        "events": [_event(e) for e in getattr(alert, "security_events", None) or []],
        "entities": [_entity(e) for e in getattr(alert, "entities", None) or []],
    }


def _event(event: Any) -> SingleJson:
    data: SingleJson = {name: getattr(event, name, None) for name in EVENT_ATTRIBUTES}
    data.update(dict(getattr(event, "additional_properties", None) or {}))
    return {k: _time(v) for k, v in data.items()}


def _entity(entity: Any) -> SingleJson:
    return {
        "identifier": getattr(entity, "identifier", ""),
        "entity_type": getattr(entity, "entity_type", ""),
        "is_internal": bool(getattr(entity, "is_internal", False)),
        "is_suspicious": bool(getattr(entity, "is_suspicious", False)),
        "additional_properties": dict(getattr(entity, "additional_properties", None) or {}),
    }


def _time(value: Any) -> Any:
    isoformat = getattr(value, "isoformat", None)
    return isoformat() if callable(isoformat) else value
