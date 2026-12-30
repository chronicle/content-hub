"""Unit tests for lossless case-description frontier watermark helpers."""

from __future__ import annotations

import random

from ..core.description_watermark import (
    compute_frontier,
    is_recently_patched,
    prune_patched_state,
    sort_candidates,
)


def _shuffled_122() -> list[tuple[str, int]]:
    """122 candidates with unique updateTimes, returned in arbitrary order."""
    rows = [(str(150300 + i), 1_000_000 + i * 10) for i in range(122)]
    random.Random(42).shuffle(rows)
    return rows


class TestSortCandidates:
    def test_sorts_by_update_time_then_id(self) -> None:
        rows = [("b", 20), ("a", 10), ("c", 10), ("d", 5)]
        assert sort_candidates(rows) == [("d", 5), ("a", 10), ("c", 10), ("b", 20)]


class TestComputeFrontier:
    def test_deferred_caps_at_min_minus_one(self) -> None:
        examined = [("1", 100), ("2", 110)]
        deferred = [("3", 120), ("4", 130)]
        assert compute_frontier(0, examined, deferred) == 119

    def test_no_deferred_uses_max_examined(self) -> None:
        examined = [("1", 100), ("2", 250), ("3", 180)]
        assert compute_frontier(50, examined, []) == 250

    def test_empty_keeps_last_run(self) -> None:
        assert compute_frontier(999, [], []) == 999

    def test_failed_patch_caps_frontier(self) -> None:
        examined = [("1", 100), ("2", 200), ("3", 300)]
        failed = [("2", 200)]
        # No deferred → max examined 300, but failed caps to 199.
        assert compute_frontier(0, examined, [], failed) == 199

    def test_failed_with_deferred_takes_min_cap(self) -> None:
        examined = [("1", 100)]
        deferred = [("9", 500)]
        failed = [("1", 100)]
        # deferred → 499; failed → 99; result 99.
        assert compute_frontier(0, examined, deferred, failed) == 99

    def test_never_moves_backward(self) -> None:
        assert compute_frontier(500, [("1", 100)], []) == 500
        assert compute_frontier(500, [], [("9", 400)]) == 500

    def test_same_millisecond_ties_are_not_lost(self) -> None:
        examined = [("1", 1000)]
        deferred = [("2", 1000), ("3", 1000)]
        # Strict > filter: watermark 999 still returns the deferred ties.
        assert compute_frontier(0, examined, deferred) == 999


class TestMultiRun122:
    def test_three_runs_cover_all_122_with_sync_limit_50(self) -> None:
        all_rows = sort_candidates(_shuffled_122())
        assert len(all_rows) == 122
        sync_limit = 50
        watermark = 0
        covered: list[str] = []

        for run in range(3):
            remaining = [
                (cid, ts) for cid, ts in all_rows if ts > watermark
            ]
            if run < 2:
                assert len(remaining) >= sync_limit
            examined = remaining[:sync_limit]
            deferred = remaining[sync_limit:]
            covered.extend(cid for cid, _ in examined)
            frontier = compute_frontier(watermark, examined, deferred)
            if deferred:
                assert frontier == min(ts for _, ts in deferred) - 1
                # Oldest deferred must still be visible next run.
                assert min(ts for _, ts in deferred) > frontier
            else:
                assert frontier == max(ts for _, ts in examined)
            watermark = frontier

        assert len(covered) == 122
        assert set(covered) == {cid for cid, _ in all_rows}
        # Idle after full coverage.
        assert [cid for cid, ts in all_rows if ts > watermark] == []


class TestRecentlyPatched:
    def test_dedupe_within_grace(self) -> None:
        assert is_recently_patched(1_000_050, 1_000_000, grace_ms=5000) is True
        assert is_recently_patched(1_000_000, 1_000_050, grace_ms=5000) is True
        assert is_recently_patched(1_010_000, 1_000_000, grace_ms=5000) is False
        assert is_recently_patched(1_000_000, None) is False

    def test_multi_run_skips_patched_without_starving_others(self) -> None:
        rows = sort_candidates([(str(i), i * 10) for i in range(1, 71)])
        sync_limit = 50
        watermark = 0
        patched: dict[str, int] = {}
        covered: list[str] = []

        # Run 1: take first 50; watermark stays below deferred.
        remaining = [(cid, ts) for cid, ts in rows if ts > watermark]
        examined = remaining[:sync_limit]
        deferred = remaining[sync_limit:]
        # PATCH bumps updateTime to a high value still within grace of patched_at.
        patch_now = max(ts for _, ts in deferred) + 1_000
        for cid, _ts in examined:
            covered.append(cid)
            patched[cid] = patch_now
        watermark = compute_frontier(watermark, examined, deferred)
        assert deferred
        assert watermark == min(ts for _, ts in deferred) - 1

        # ListCases returns PATCH-bumped cases (above watermark) + deferred.
        bumped = []
        for cid, ts in rows:
            if cid in patched:
                bumped.append((cid, patched[cid]))
            else:
                bumped.append((cid, ts))
        bumped = sort_candidates(bumped)

        # Run 2: skip recently patched without burning sync_limit; take deferred.
        remaining = []
        skipped = 0
        for cid, ts in bumped:
            if ts <= watermark:
                continue
            if is_recently_patched(ts, patched.get(cid)):
                skipped += 1
                continue
            remaining.append((cid, ts))
        assert skipped == 50
        examined = remaining[:sync_limit]
        deferred = remaining[sync_limit:]
        covered.extend(cid for cid, _ in examined)
        watermark = compute_frontier(watermark, examined, deferred)

        assert len(covered) == 70
        assert set(covered) == {cid for cid, _ in rows}
        assert deferred == []


class TestPrunePatchedState:
    def test_prunes_old_and_caps_size(self) -> None:
        now = 10_000_000
        patched = {
            "old": now - (8 * 24 * 60 * 60 * 1000),
            "new": now - 1000,
        }
        cleaned = prune_patched_state(patched, now)
        assert "old" not in cleaned
        assert cleaned["new"] == now - 1000

        huge = {str(i): now - i for i in range(6000)}
        capped = prune_patched_state(huge, now, max_entries=5000)
        assert len(capped) == 5000
