"""Case open/closed ↔ Vega incident userStatus helpers for Sync Alerts."""

from __future__ import annotations

from .comment_sync import with_comment_prefix
from .constants import (
    COMMENT_PREFIX_SECOPS,
    SEVERITY_SYNC_TO_SECOPS,
    SEVERITY_SYNC_TO_VEGA,
    SYNC_RESOLVED_STATUS,
)

# SecOps has no mid-states: IN REVIEW / ON HOLD both mean "case open".
_VEGA_OPEN_USER_STATUSES = frozenset({"OPEN", "IN REVIEW", "ON HOLD"})

# SecOps close reason → (Vega verdict, Vega closure reason → verdictReasoning).
_SECOPS_CLOSE_REASON_TO_VEGA: dict[str, tuple[str, str]] = {
    "MALICIOUS": ("MALICIOUS", "True positive, remediated"),
    "NOT MALICIOUS": ("BENIGN", "False positive, benign"),
    "MAINTENANCE": ("BENIGN", "False positive, benign"),
    "INCONCLUSIVE": ("INCONCLUSIVE", "Insufficient data"),
}


def normalize_vega_user_status(value: str | None) -> str:
    return str(value or "").strip().upper().replace("_", " ")


def normalize_secops_close_reason(value: str | None) -> str:
    return " ".join(str(value or "").strip().upper().replace("_", " ").split())


def map_secops_close_reason_to_vega(reason: str | None) -> tuple[str, str] | None:
    """Return ``(verdict, verdict_reasoning)`` or None when the reason is unmapped."""
    key = normalize_secops_close_reason(reason)
    if not key:
        return None
    return _SECOPS_CLOSE_REASON_TO_VEGA.get(key)


def vega_user_status_means_closed(status: str | None) -> bool:
    return normalize_vega_user_status(status) == SYNC_RESOLVED_STATUS


def vega_user_status_means_open(status: str | None) -> bool:
    return normalize_vega_user_status(status) in _VEGA_OPEN_USER_STATUSES


def secops_status_to_vega_user_status(*, case_closed: bool) -> str:
    """SecOps → Vega: closed→RESOLVED, open→OPEN (collapses mid-states)."""
    return SYNC_RESOLVED_STATUS if case_closed else "OPEN"


def format_secops_closure_for_vega(
    *,
    reason: str = "",
    root_cause: str = "",
    comment: str = "",
) -> str:
    """Build ``[SecOps] …`` incident comment from SecOps case closure fields."""
    parts: list[str] = []
    reason_text = str(reason or "").strip()
    root_text = str(root_cause or "").strip()
    comment_text = str(comment or "").strip()
    if reason_text:
        parts.append(f"Reason: {reason_text}")
    if root_text:
        parts.append(f"Root cause: {root_text}")
    if comment_text:
        parts.append(f"Comment: {comment_text}")
    body = " | ".join(parts) if parts else "Case closed in SecOps"
    return with_comment_prefix(body, COMMENT_PREFIX_SECOPS)


def status_sync_direction(
    *,
    bidirectional: bool,
    vega_closed: bool,
    secops_closed: bool,
    vega_updated_ms: int,
    secops_updated_ms: int,
    last_run_ms: int,
) -> str | None:
    """Sync only for updates after the job watermark (Max Hours Backwards / last_run).

    No first-touch seed. Checkbox off → no sync. Checkbox on → newer-wins (tie → Vega).
    """
    if vega_closed == secops_closed:
        return None
    if not bidirectional:
        return None
    watermark = int(last_run_ms or 0)
    vega_ms = int(vega_updated_ms or 0)
    secops_ms = int(secops_updated_ms or 0)
    vega_fresh = vega_ms > watermark
    secops_fresh = secops_ms > watermark
    if not vega_fresh and not secops_fresh:
        return None
    if secops_fresh and (not vega_fresh or secops_ms > vega_ms):
        return SEVERITY_SYNC_TO_VEGA
    if vega_fresh:
        return SEVERITY_SYNC_TO_SECOPS
    return None
