"""Find the Vega incident and signal that a playbook action runs on.

An action runs on one alert (alert scope) or on the whole case (case
scope: a case playbook, or a manual action at case level). On an alert it
means that alert's signal and incident. On a case there is no current
alert, and the incident is the one the Sync Cases job keeps the case in
step with.
"""

from __future__ import annotations

import json
from typing import Any

from .case_content import extract_signal_id_from_ticket, incident_ids_from_soar_alert
from .case_events import _case_alerts
from .constants import CASE_SYNC_STATE_CONTEXT_KEY
from .utils import iter_current_vega_ids


def _current_alert(siemplify: object) -> Any:
    """The alert the action runs on, or None on a case. Some SDK versions raise there instead."""
    try:
        return getattr(siemplify, "current_alert", None)
    except Exception:
        return None


def _case_incident(siemplify: object) -> str:
    """The incident the Sync Cases job recorded for this case, or '' before its first sync."""
    try:
        raw = siemplify.get_case_context_property(CASE_SYNC_STATE_CONTEXT_KEY)
        state = json.loads(raw) if isinstance(raw, str) else raw
    except Exception:
        return ""
    return str(state.get("incident") or "").strip() if isinstance(state, dict) else ""


def current_incident_id(siemplify: object) -> str:
    """The Vega incident of the current alert; on a case, the incident the case stands for.

    The incident id is read from the alert's ticket id. The alert's events
    carry the signal's id, which is not an incident id. A case that holds
    alerts of several incidents (cases merged in SecOps) stands for the one
    the job follows, else for the one with the most alerts.
    """
    current = _current_alert(siemplify)
    if current is not None:
        ids = incident_ids_from_soar_alert(current)
        if ids:
            return ids[0]
    recorded = _case_incident(siemplify)
    if recorded:
        return recorded
    counts: dict[str, int] = {}
    for alert in _case_alerts(siemplify):
        for incident_id in incident_ids_from_soar_alert(alert)[:1]:
            counts[incident_id] = counts.get(incident_id, 0) + 1
    return max(counts, key=lambda incident_id: counts[incident_id]) if counts else ""


def current_signal_ids(siemplify: object) -> list[str]:
    """The Vega signal of the current alert: from its ticket id, then from its events. Empty on a case."""
    ids: list[str] = []
    current = _current_alert(siemplify)
    if current is None:
        return ids
    for attribute in ("ticket_id", "external_id"):
        signal_id = extract_signal_id_from_ticket(str(getattr(current, attribute, None) or ""))
        if signal_id and signal_id not in ids:
            ids.append(signal_id)
    # The first alert of a case carries one event that describes the incident: its Vega id is not a signal's.
    incident_ids = incident_ids_from_soar_alert(current)
    for candidate in iter_current_vega_ids(siemplify):
        if candidate not in ids and candidate not in incident_ids:
            ids.append(candidate)
    return ids
