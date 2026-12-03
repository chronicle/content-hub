"""Case ↔ Vega incident comment helpers for Sync Alerts."""

from __future__ import annotations

import hashlib
from typing import Any

from .constants import COMMENT_PREFIX_SECOPS, COMMENT_PREFIX_VEGA
from .utils import parse_iso_timestamp


def strip_comment_prefix(text: str) -> str:
    value = str(text or "").strip()
    for prefix in (COMMENT_PREFIX_VEGA, COMMENT_PREFIX_SECOPS):
        if value.startswith(prefix):
            return value[len(prefix) :].strip()
    return value


def comment_fingerprint(text: str) -> str:
    return hashlib.sha256(strip_comment_prefix(text).casefold().encode("utf-8")).hexdigest()


def with_comment_prefix(text: str, prefix: str) -> str:
    value = str(text or "").strip()
    if not value:
        return ""
    if value.startswith(COMMENT_PREFIX_VEGA) or value.startswith(COMMENT_PREFIX_SECOPS):
        return value
    return f"{prefix} {value}"


def comment_added_ms(comment: dict[str, Any] | None) -> int:
    raw = str((comment or {}).get("addedAt") or "").strip()
    parsed = parse_iso_timestamp(raw) if raw else None
    if not parsed:
        return 0
    return int(parsed.timestamp() * 1000)


def iter_vega_comments_to_case(
    vega_comments: list[dict[str, Any]],
    *,
    case_fingerprints: set[str],
    last_run_ms: int,
) -> list[str]:
    """Vega incident comments that should be posted to SecOps."""
    pending: list[str] = []
    seen = set(case_fingerprints)
    for row in vega_comments:
        if not isinstance(row, dict):
            continue
        text = str(row.get("text") or "").strip()
        if not text or text.startswith(COMMENT_PREFIX_SECOPS):
            continue
        added_ms = comment_added_ms(row)
        if last_run_ms > 0 and added_ms > 0 and added_ms <= last_run_ms:
            continue
        fp = comment_fingerprint(text)
        if fp in seen:
            continue
        seen.add(fp)
        pending.append(with_comment_prefix(text, COMMENT_PREFIX_VEGA))
    return pending


def iter_case_comments_to_vega(
    case_comments: list[dict[str, Any]],
    *,
    vega_fingerprints: set[str],
) -> list[str]:
    """SecOps case comments that should be posted to Vega."""
    pending: list[str] = []
    seen = set(vega_fingerprints)
    for row in case_comments:
        if not isinstance(row, dict):
            continue
        text = str(row.get("comment") or "").strip()
        if not text or text.startswith(COMMENT_PREFIX_VEGA):
            continue
        fp = comment_fingerprint(text)
        if fp in seen:
            continue
        seen.add(fp)
        pending.append(with_comment_prefix(text, COMMENT_PREFIX_SECOPS))
    return pending
