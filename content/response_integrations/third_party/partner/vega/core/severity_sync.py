"""Bidirectional Vega ↔ SecOps severity/priority helpers for Sync Alerts."""

from __future__ import annotations

from enum import Enum
from typing import Any

from .constants import (
    ALERT_PRIORITY_TO_SEVERITY,
    SEVERITY_SYNC_TO_SECOPS,
    SEVERITY_SYNC_TO_VEGA,
    SEVERITY_TO_ALERT_PRIORITY,
)
from .mapping import RELATED_ALERTS_TITLE_MARK
from .utils import parse_iso_timestamp


def severity_to_priority(severity: str) -> int | None:
    """Map Vega severity to SecOps priority int, or None if unknown."""
    key = str(severity or "").strip().upper()
    if key not in SEVERITY_TO_ALERT_PRIORITY:
        return None
    return int(SEVERITY_TO_ALERT_PRIORITY[key])


def priority_to_severity(priority: Any) -> str | None:
    """Map SecOps alert/case priority to Vega severity, or None if unmappable."""
    if priority is None:
        return None
    if isinstance(priority, Enum):
        priority = priority.value
    if isinstance(priority, str):
        text = priority.strip()
        if not text:
            return None
        upper = text.upper().removeprefix("PRIORITY_").removeprefix("PRIORITY")
        if upper in SEVERITY_TO_ALERT_PRIORITY:
            return upper
        if upper in {"INFO", "INFORMATIVE", "UNCHANGED", "UNSPECIFIED"}:
            return None
        if text.isdigit() or (text.startswith("-") and text[1:].isdigit()):
            priority = int(text)
        else:
            return None
    try:
        value = int(priority)
    except (TypeError, ValueError):
        return None
    return ALERT_PRIORITY_TO_SEVERITY.get(value)


def record_updated_ms(record: dict[str, Any] | None) -> int:
    """Vega alert/incident last-updated time in unix ms (0 if unknown)."""
    raw = str(
        (record or {}).get("updatedAt")
        or (record or {}).get("lastUpdated")
        or (record or {}).get("createdAt")
        or ""
    ).strip()
    parsed = parse_iso_timestamp(raw) if raw else None
    if not parsed:
        return 0
    return int(parsed.timestamp() * 1000)


def severity_sync_direction(
    *,
    vega_severity: str,
    secops_severity: str,
    vega_updated_ms: int,
    secops_updated_ms: int,
) -> str | None:
    """Return which side to write, or None when already aligned.

    Newer entity modification wins. Equal timestamps prefer Vega.
    """
    left = str(vega_severity or "").strip().upper()
    right = str(secops_severity or "").strip().upper()
    if not left or not right or left == right:
        return None
    if int(secops_updated_ms or 0) > int(vega_updated_ms or 0):
        return SEVERITY_SYNC_TO_VEGA
    return SEVERITY_SYNC_TO_SECOPS


def case_priority_sync_direction(
    *,
    seeded: bool,
    bidirectional: bool,
    vega_severity: str,
    secops_severity: str | None,
    vega_updated_ms: int,
    secops_updated_ms: int,
) -> str | None:
    """First touch always Vega → SecOps; later runs only when bidirectional is on."""
    left = str(vega_severity or "").strip().upper()
    right = str(secops_severity or "").strip().upper()
    if not left:
        return None
    if right and left == right:
        return None
    if not seeded:
        return SEVERITY_SYNC_TO_SECOPS
    if not bidirectional:
        return None
    if right:
        return severity_sync_direction(
            vega_severity=left,
            secops_severity=right,
            vega_updated_ms=vega_updated_ms,
            secops_updated_ms=secops_updated_ms,
        )
    return SEVERITY_SYNC_TO_SECOPS


def is_incident_case_for_priority(case_name: str) -> bool:
    """True when this SecOps case should map case priority ↔ Vega incident severity."""
    lowered = str(case_name or "").strip().lower()
    if not lowered:
        return False
    if RELATED_ALERTS_TITLE_MARK in lowered or "(cluster " in lowered or "(batch " in lowered:
        return False
    return True


def index_vega_alerts(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Index Vega alert rows by id and vegaAlertId."""
    indexed: dict[str, dict[str, Any]] = {}
    for row in records:
        if not isinstance(row, dict):
            continue
        for key in ("id", "vegaAlertId"):
            value = str(row.get(key) or "").strip()
            if value:
                indexed[value] = row
    return indexed
