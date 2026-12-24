"""Case open/closed ↔ Vega incident userStatus helpers for Sync Alerts."""

from __future__ import annotations

import json

from .comment_sync import with_comment_prefix
from .constants import (
    COMMENT_PREFIX_SECOPS,
    SEVERITY_SYNC_TO_SECOPS,
    SEVERITY_SYNC_TO_VEGA,
    STATUS_CLOSE_ROOT_CAUSE,
    STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE,
    STATUS_CLOSE_ROOT_CAUSE_UNKNOWN,
    SYNC_RESOLVED_STATUS,
)

# SecOps has no mid-states: IN REVIEW / ON HOLD both mean "case open".
_VEGA_OPEN_USER_STATUSES = frozenset({"OPEN", "IN REVIEW", "ON HOLD"})

# SecOps close reason → (Vega verdict, Vega closure reason → verdictReasoning).
_SECOPS_CLOSE_REASON_TO_VEGA: dict[str, tuple[str, str]] = {
    "MALICIOUS": ("MALICIOUS", "True positive, remediated"),
    "NOT MALICIOUS": ("BENIGN", "False positive, benign"),
    "NOTMALICIOUS": ("BENIGN", "False positive, benign"),
    "MAINTENANCE": ("BENIGN", "False positive, benign"),
    "INCONCLUSIVE": ("INCONCLUSIVE", "Insufficient data"),
}

# Vega verdict → SecOps close reason (editable via Sync Alerts job JSON param).
# API close_case expects NotMalicious (no space), not "Not Malicious".
_DEFAULT_VEGA_VERDICT_TO_SECOPS: dict[str, str] = {
    "MALICIOUS": "Malicious",
    "BENIGN": "NotMalicious",
    "*": "Inconclusive",
}

# Canonical values accepted by soar close_case / sync_product_status_to_case.
_SECOPS_CLOSE_REASON_CANON: dict[str, str] = {
    "MALICIOUS": "Malicious",
    "NOT MALICIOUS": "NotMalicious",
    "NOTMALICIOUS": "NotMalicious",
    "MAINTENANCE": "Maintenance",
    "INCONCLUSIVE": "Inconclusive",
}

_SECOPS_ROOT_CAUSE_BY_REASON: dict[str, str] = {
    "Malicious": STATUS_CLOSE_ROOT_CAUSE_UNKNOWN,
    "NotMalicious": STATUS_CLOSE_ROOT_CAUSE_UNKNOWN,
    "Maintenance": STATUS_CLOSE_ROOT_CAUSE,
    "Inconclusive": STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE,
}


def normalize_vega_user_status(value: str | None) -> str:
    return str(value or "").strip().upper().replace("_", " ")


def normalize_secops_close_reason(value: str | None) -> str:
    return " ".join(str(value or "").strip().upper().replace("_", " ").split())


def normalize_vega_verdict(value: str | None) -> str:
    return " ".join(str(value or "").strip().upper().replace("_", " ").split())


def canonicalize_secops_close_reason(value: str | None) -> str | None:
    """Return a platform close-reason label, or None if unknown."""
    key = normalize_secops_close_reason(value)
    if not key:
        return None
    return _SECOPS_CLOSE_REASON_CANON.get(key)


def default_vega_close_reason_mapping() -> dict[str, str]:
    return dict(_DEFAULT_VEGA_VERDICT_TO_SECOPS)


def parse_vega_close_reason_mapping(raw: str | None) -> tuple[dict[str, str], str | None]:
    """Parse job JSON into verdict→reason map. On error, return defaults + message."""
    defaults = default_vega_close_reason_mapping()
    text = str(raw or "").strip()
    if not text:
        return defaults, None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return defaults, f"invalid JSON ({exc})"
    if not isinstance(data, dict):
        return defaults, "must be a JSON object"
    parsed: dict[str, str] = {}
    for key, value in data.items():
        verdict_key = "*" if str(key).strip() == "*" else normalize_vega_verdict(str(key))
        reason = str(value or "").strip()
        if not verdict_key or not reason:
            continue
        parsed[verdict_key] = reason
    if not parsed:
        return defaults, "empty mapping"
    parsed.setdefault("*", defaults["*"])
    return parsed, None


def secops_root_cause_for_reason(reason: str) -> str:
    """Root cause must match the close reason or SecOps rejects the close."""
    canon = canonicalize_secops_close_reason(reason) or "Inconclusive"
    return _SECOPS_ROOT_CAUSE_BY_REASON.get(canon, STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE)


def map_vega_verdict_to_secops_close(
    verdict: str | None,
    mapping: dict[str, str] | None = None,
) -> tuple[str, str]:
    """Return ``(secops_reason, root_cause)`` for closing from a Vega verdict."""
    table = mapping if mapping is not None else default_vega_close_reason_mapping()
    key = normalize_vega_verdict(verdict)
    raw_reason = ""
    if key:
        raw_reason = str(table.get(key) or "").strip()
    if not raw_reason:
        raw_reason = str(table.get("*") or "").strip() or "Inconclusive"
    reason = canonicalize_secops_close_reason(raw_reason) or "Inconclusive"
    return reason, secops_root_cause_for_reason(reason)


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
    seeded: bool = True,
    bidirectional: bool,
    vega_closed: bool,
    secops_closed: bool,
    vega_updated_ms: int,
    secops_updated_ms: int,
    last_run_ms: int,
) -> str | None:
    """First touch: close SecOps case if Vega is RESOLVED (never push OPEN → Vega).

    Later runs: sync only for updates after the job watermark when checkbox is on.
    """
    if vega_closed == secops_closed:
        return None
    if not seeded:
        return SEVERITY_SYNC_TO_SECOPS if (vega_closed and not secops_closed) else None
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


def should_suppress_vega_to_secops_close(*, closed_from_secops: bool) -> bool:
    """Skip Vega→SecOps close when this resolve was pushed from SecOps."""
    return bool(closed_from_secops)
