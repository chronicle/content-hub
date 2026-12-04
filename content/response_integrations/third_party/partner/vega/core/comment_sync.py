"""Case ↔ Vega incident comment helpers for Sync Alerts."""

from __future__ import annotations

import hashlib
from typing import Any

from .constants import COMMENT_PREFIX_SECOPS, COMMENT_PREFIX_VEGA
from .utils import parse_iso_timestamp

_AUTHOR_SEP = " | "


def strip_comment_prefix(text: str) -> str:
    value = str(text or "").strip()
    for prefix in (COMMENT_PREFIX_VEGA, COMMENT_PREFIX_SECOPS):
        if value.startswith(prefix):
            return value[len(prefix) :].strip()
    return value


def message_for_fingerprint(text: str) -> str:
    """Normalize comment text for dedupe (strip sync prefix and optional author)."""
    stripped = strip_comment_prefix(text)
    if _AUTHOR_SEP in stripped:
        return stripped.split(_AUTHOR_SEP, 1)[1].strip()
    return stripped


def comment_fingerprint(text: str) -> str:
    return hashlib.sha256(message_for_fingerprint(text).casefold().encode("utf-8")).hexdigest()


def with_comment_prefix(text: str, prefix: str) -> str:
    value = str(text or "").strip()
    if not value:
        return ""
    if value.startswith(COMMENT_PREFIX_VEGA) or value.startswith(COMMENT_PREFIX_SECOPS):
        return value
    return f"{prefix} {value}"


def vega_added_by_name(added_by: Any) -> str:
    if isinstance(added_by, dict):
        for key in ("displayName", "name", "email", "userId"):
            value = str(added_by.get(key) or "").strip()
            if value:
                return value
        return ""
    return str(added_by or "").strip()


def format_vega_comment_for_secops(text: str, added_by: Any = None) -> str:
    """Build SecOps wall text: ``[Vega] Author | message`` (author optional)."""
    message = str(text or "").strip()
    if not message:
        return ""
    if message.startswith(COMMENT_PREFIX_VEGA) or message.startswith(COMMENT_PREFIX_SECOPS):
        return message
    author = vega_added_by_name(added_by)
    body = f"{author}{_AUTHOR_SEP}{message}" if author else message
    return with_comment_prefix(body, COMMENT_PREFIX_VEGA)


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
    last_run_ms: int = 0,
    include_all: bool = False,
) -> list[str]:
    """Vega incident comments that should be posted to SecOps.

    ``include_all=True`` (first-touch population) ignores ``last_run_ms`` and
    also seeds ``[SecOps]``-prefixed rows (so missing case-wall copies return).
    Later runs still skip ``[SecOps]`` to avoid loops.

    Dedupe is per text+addedAt (same body at different times is allowed on the
    case wall). ``case_fingerprints`` is unused — SecOps does not dedupe for us.
    """
    del case_fingerprints
    pending: list[str] = []
    seen_instances: set[str] = set()
    for row in vega_comments:
        if not isinstance(row, dict):
            continue
        text = str(row.get("text") or "").strip()
        if not text:
            continue
        is_secops_origin = text.startswith(COMMENT_PREFIX_SECOPS)
        if is_secops_origin and not include_all:
            continue
        added_ms = comment_added_ms(row)
        if not include_all:
            if last_run_ms > 0 and added_ms > 0 and added_ms <= last_run_ms:
                continue
        # Same message twice on Vega (different addedAt) → two case comments.
        instance_key = f"{comment_fingerprint(text)}:{added_ms}"
        if instance_key in seen_instances:
            continue
        seen_instances.add(instance_key)
        if is_secops_origin:
            # Keep original body; do not wrap as [Vega].
            pending.append(text)
        else:
            pending.append(format_vega_comment_for_secops(text, row.get("addedBy")))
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
