"""Case ↔ Vega incident single-assignee helpers for Sync Alerts."""

from __future__ import annotations

from typing import Any

from .constants import SEVERITY_SYNC_TO_SECOPS, SEVERITY_SYNC_TO_VEGA
from .severity_sync import severity_sync_direction


def normalize_assignee_key(value: Any) -> str:
    return str(value or "").strip().casefold()


def vega_single_assignee_email(incident: dict[str, Any] | None) -> str:
    """Return Vega incident single ``assignee.email`` (ignore multi ``assignees``)."""
    assignee = (incident or {}).get("assignee")
    if not isinstance(assignee, dict):
        return ""
    return str(assignee.get("email") or "").strip()


def assignee_sync_direction(
    *,
    seeded: bool,
    bidirectional: bool,
    vega_email: str,
    secops_email: str,
    vega_updated_ms: int,
    secops_updated_ms: int,
) -> str | None:
    """First touch: Vega → SecOps when Vega has an assignee.

    If Vega is empty and bi-di is on, allow SecOps → Vega so SecOps can assign first.
    Later: population or newer-wins bi-di.
    """
    left = normalize_assignee_key(vega_email)
    right = normalize_assignee_key(secops_email)
    if not left and not right:
        return None
    if left and right and left == right:
        return None
    if not seeded:
        if left:
            return SEVERITY_SYNC_TO_SECOPS
        if bidirectional and right:
            return SEVERITY_SYNC_TO_VEGA
        return None
    if bidirectional:
        if left and right:
            return severity_sync_direction(
                vega_severity=left,
                secops_severity=right,
                vega_updated_ms=vega_updated_ms,
                secops_updated_ms=secops_updated_ms,
            )
        if right and not left:
            return SEVERITY_SYNC_TO_VEGA
        if left and not right:
            return SEVERITY_SYNC_TO_SECOPS
        return None
    return SEVERITY_SYNC_TO_SECOPS if left else None
