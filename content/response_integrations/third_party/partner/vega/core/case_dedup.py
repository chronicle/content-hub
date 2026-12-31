"""Helpers for Max Alerts in Case slot accounting during ingest."""

from __future__ import annotations


def ingested_signal_count(incident_id: str, ingested_set: set[str]) -> int:
    incident_id = str(incident_id or "").strip()
    if not incident_id:
        return 0
    prefix = f"{incident_id}:"
    return sum(1 for key in ingested_set if str(key).startswith(prefix))


def remaining_ingest_slots(incident_id: str, ingested_set: set[str], max_alerts: int) -> int:
    cap = max(0, int(max_alerts))
    return max(0, cap - ingested_signal_count(incident_id, ingested_set))
