"""Lossless frontier watermark helpers for Flare case-description jobs.

The watermark may only advance to the point where every case at or before it
has been decided. Deferred (sync_limit) and failed PATCH cases pull the
frontier back so nothing is permanently skipped.
"""

from __future__ import annotations

from typing import Iterable, Sequence

# Default grace window for skipping cases we just PATCHed (updateTime bump).
DEFAULT_PATCH_GRACE_MS = 5000
# Keep patched-state entries for a week; prune older / oversized maps.
PATCHED_STATE_TTL_MS = 7 * 24 * 60 * 60 * 1000
PATCHED_STATE_MAX_ENTRIES = 5000


def sort_candidates(
    rows: Sequence[tuple[str, int]],
) -> list[tuple[str, int]]:
    """Sort ``(case_id, updateTime)`` ascending; id is the tiebreaker.

    Does not rely on server ``orderBy``.
    """
    normalized: list[tuple[str, int]] = []
    for case_id, update_ms in rows:
        try:
            ts = int(update_ms or 0)
        except (TypeError, ValueError):
            ts = 0
        normalized.append((str(case_id), ts))
    return sorted(normalized, key=lambda item: (item[1], item[0]))


def compute_frontier(
    last_run_ms: int,
    examined: Iterable[tuple[str, int]] | None,
    deferred: Iterable[tuple[str, int]] | None,
    failed: Iterable[tuple[str, int]] | None = None,
) -> int:
    """Return the next safe watermark in unix milliseconds.

    Rules:
    - Deferred remaining: ``min(deferred updateTime) - 1`` (keeps same-ms ties).
    - Nothing deferred: max examined ``updateTime``.
    - Any PATCH failure: also cap at ``min(failed updateTime) - 1``.
    - Never move below ``last_run_ms``.
    """
    try:
        baseline = int(last_run_ms or 0)
    except (TypeError, ValueError):
        baseline = 0

    examined_list = [(str(cid), int(ts or 0)) for cid, ts in (examined or [])]
    deferred_list = [(str(cid), int(ts or 0)) for cid, ts in (deferred or [])]
    failed_list = [(str(cid), int(ts or 0)) for cid, ts in (failed or [])]

    if deferred_list:
        min_deferred = min(ts for _, ts in deferred_list)
        frontier = min_deferred - 1
    elif examined_list:
        frontier = max(ts for _, ts in examined_list)
    else:
        frontier = baseline

    failed_times = [ts for _, ts in failed_list if ts > 0]
    if failed_times:
        frontier = min(frontier, min(failed_times) - 1)

    return max(baseline, frontier)


def is_recently_patched(
    update_ms: int,
    patched_at_ms: int | None,
    grace_ms: int = DEFAULT_PATCH_GRACE_MS,
) -> bool:
    """True when ``update_ms`` looks like our own recent description PATCH bump."""
    if patched_at_ms is None:
        return False
    try:
        update_ms = int(update_ms or 0)
        patched_at_ms = int(patched_at_ms)
        grace_ms = int(grace_ms)
    except (TypeError, ValueError):
        return False
    if update_ms <= 0 or patched_at_ms <= 0 or grace_ms < 0:
        return False
    return abs(update_ms - patched_at_ms) <= grace_ms


def prune_patched_state(
    patched: dict[str, int],
    now_ms: int,
    *,
    ttl_ms: int = PATCHED_STATE_TTL_MS,
    max_entries: int = PATCHED_STATE_MAX_ENTRIES,
) -> dict[str, int]:
    """Drop stale patched entries and cap map size (newest kept)."""
    try:
        now_ms = int(now_ms or 0)
    except (TypeError, ValueError):
        now_ms = 0
    cutoff = now_ms - int(ttl_ms) if now_ms and ttl_ms else 0
    cleaned: dict[str, int] = {}
    for case_id, patched_at in (patched or {}).items():
        try:
            patched_at_i = int(patched_at)
        except (TypeError, ValueError):
            continue
        if cutoff and patched_at_i < cutoff:
            continue
        cleaned[str(case_id)] = patched_at_i
    if len(cleaned) <= max_entries:
        return cleaned
    newest = sorted(cleaned.items(), key=lambda item: item[1], reverse=True)
    return dict(newest[:max_entries])
