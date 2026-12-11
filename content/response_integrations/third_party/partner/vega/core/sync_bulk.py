"""Bulk / time-window helpers for Sync Alerts Vega lookups."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from .constants import ENTITY_TYPE_INCIDENT
from .mapping import record_display_id, record_id
from .utils import to_iso


def ms_to_iso(ms: int) -> str:
    return to_iso(datetime.fromtimestamp(max(0, int(ms)) / 1000.0, tz=UTC))


def incident_index_keys(record: dict[str, Any] | None) -> set[str]:
    record = record or {}
    keys = {
        record_id(record, ENTITY_TYPE_INCIDENT),
        record_display_id(record, ENTITY_TYPE_INCIDENT),
        str(record.get("vegaUniqueIncidentId") or "").strip(),
        str(record.get("vegaIncidentId") or "").strip(),
        str(record.get("incidentId") or "").strip(),
        str(record.get("id") or "").strip(),
    }
    keys.discard("")
    return keys


def alert_related_incident_ids(record: dict[str, Any] | None) -> list[str]:
    record = record or {}
    ids: list[str] = []
    seen: set[str] = set()

    def _add(value: str) -> None:
        text = str(value or "").strip()
        if text and text not in seen:
            seen.add(text)
            ids.append(text)

    for rel in record.get("relatedIncidents") or []:
        if not isinstance(rel, dict):
            continue
        _add(str(rel.get("incidentId") or rel.get("id") or ""))
    escalation = record.get("escalation") if isinstance(record.get("escalation"), dict) else {}
    incident = escalation.get("incident") if isinstance(escalation.get("incident"), dict) else {}
    _add(str(incident.get("incidentId") or incident.get("id") or ""))
    return ids
