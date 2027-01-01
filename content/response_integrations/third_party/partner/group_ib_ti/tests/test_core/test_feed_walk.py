"""core/feed.FeedWalk: tie-safe paging of a TI feed.

The live API's cursor is exclusive and several records can share one ``seqUpdate``; a page that ends inside such a
group makes the next request (from the page's top-level ``seqUpdate``, what ciaops sends) skip the rest of the group.
The mock here pages exactly that way (``MockGroupIBTI.set_cursor_feed``); every id is synthetic.
"""

from __future__ import annotations

import pytest

from group_ib_ti.core.adapter import GroupIBTIPoller
from group_ib_ti.core.feed import (  # The library walk (was create_update_generator)
    TIE_SEEN_LIMIT,
    FeedWalk,
    create_update_walk,
    drain,
    raw_items,
)
from group_ib_ti.core.transport import ResponseTooLarge

from ..core.product import MockGroupIBTI

API = "https://tap.group-ib.com/api/v2/"
LEAK = "osi/public_leak"
ACC = "compromised/account_group"
BASE = 1_790_000_000_000_000
MIB = 1024 * 1024


def _rec(n: int, seq: int) -> dict:
    return {"id": f"syn-{n:04d}", "seqUpdate": seq}


def _feed(*groups: int) -> list[dict]:
    """Records in feed order: each number is the size of a group sharing one seqUpdate (1 = no tie)."""
    records, n = [], 0
    for g, size in enumerate(groups, start=1):
        for _ in range(size):
            n += 1
            records.append(_rec(n, BASE + 10 * g))
    return records


def _poller() -> GroupIBTIPoller:
    return GroupIBTIPoller(username="u", api_key="k", api_url=API)


def _ids(records: list[dict]) -> list[str]:
    return [r["id"] for r in records]


class Log:
    def __init__(self) -> None:
        self.lines: list[tuple[str, str]] = []

    def info(self, msg) -> None:
        self.lines.append(("info", str(msg)))

    def warn(self, msg) -> None:
        self.lines.append(("warn", str(msg)))

    def error(self, msg) -> None:
        self.lines.append(("error", str(msg)))

    def text(self, level: str) -> str:
        return "\n".join(m for lv, m in self.lines if lv == level)


def _walk(collection: str, cursor: int, limit: int, **kwargs) -> tuple[list[dict], FeedWalk]:
    max_records = kwargs.pop("max_records", None)
    walk = FeedWalk(_poller(), collection, cursor, limit=limit, log=kwargs.pop("log", Log()), **kwargs)
    records, _ = drain(iter(walk), raw_items, max_records=max_records)
    return records, walk


class TestTies:
    def test_the_ciaops_walk_loses_the_mates_of_a_tie_split_by_a_page_boundary(self, gib: MockGroupIBTI) -> None:
        # The defect, reproduced: 9 single records, a group of 3, 5 singles; pages of 10 end on the group's first.
        records = _feed(*([1] * 9), 3, *([1] * 5))
        gib.set_cursor_feed(ACC, records)
        got, _ = drain(create_update_walk(_poller(), ACC, sequpdate=BASE, limit=10), raw_items)
        assert len(got) == len(records) - 2

    @pytest.mark.parametrize("group", [2, 3, 8])
    def test_a_tie_split_by_a_page_boundary_loses_nothing(self, gib: MockGroupIBTI, group: int) -> None:
        records = _feed(*([1] * 9), group, *([1] * 5))
        gib.set_cursor_feed(ACC, records)
        got, _ = _walk(ACC, BASE, 10)
        assert _ids(got) == _ids(records)

    def test_every_record_is_delivered_once(self, gib: MockGroupIBTI) -> None:
        records = _feed(2, 1, 4, 1, 1, 8, 3, *([1] * 12), 2)
        gib.set_cursor_feed(ACC, records)
        got, _ = _walk(ACC, BASE, 5)
        assert _ids(got) == _ids(records)

    def test_the_next_request_backs_up_one_and_the_end_of_feed_stops_on_redelivered_records(
        self, gib: MockGroupIBTI
    ) -> None:
        records = _feed(*([1] * 12))
        gib.set_cursor_feed(ACC, records)
        got, _ = _walk(ACC, BASE, 10)
        sent = [int(p["seqUpdate"]) for _, p in gib.updated_requests]
        assert _ids(got) == _ids(records)
        top_1 = records[9]["seqUpdate"]
        top_2 = records[-1]["seqUpdate"]
        assert sent == [BASE, top_1 - 1, top_2 - 1]  # the last answer is only the re-delivered boundary record: done

    def test_a_tie_larger_than_the_page_doubles_the_page_once(self, gib: MockGroupIBTI) -> None:
        records = _feed(1, 5, 1)
        gib.set_cursor_feed(ACC, records)
        got, _ = _walk(ACC, BASE, 3)
        assert _ids(got) == _ids(records)
        assert any(p["limit"] == "6" for _, p in gib.updated_requests)

    def test_a_tie_larger_than_twice_the_page_takes_the_exclusive_step_and_warns_with_the_count(
        self, gib: MockGroupIBTI
    ) -> None:
        records = _feed(1, 20, 2)
        gib.set_cursor_feed(ACC, records)
        log = Log()
        got, _ = _walk(ACC, BASE, 3, log=log)
        got_ids = _ids(got)
        assert got_ids[-2:] == _ids(records)[-2:]  # the feed went on past the group: no loop
        lost = len(records) - len(got_ids)
        assert lost > 0 and len(set(got_ids)) == len(got_ids)
        assert "larger than a page" in log.text("warn") and f"up to {lost}" in log.text("warn")

    def test_the_params_are_ciaops_s_except_the_cursor(self, gib: MockGroupIBTI) -> None:
        records = _feed(*([1] * 25))
        gib.set_cursor_feed(ACC, records)
        drain(
            create_update_walk(_poller(), ACC, sequpdate=BASE, limit=10, query="type:x", apply_hunting_rules=True),
            raw_items,
        )
        theirs = [p for _, p in gib.updated_requests]
        gib.updated_requests.clear()
        _walk(ACC, BASE, 10, query="type:x", apply_hunting_rules=True)
        ours = [p for _, p in gib.updated_requests]
        assert ours[0] == theirs[0]
        strip = lambda p: {k: v for k, v in p.items() if k != "seqUpdate"}  # noqa: E731
        assert [strip(p) for p in ours[1:]] == [strip(p) for p in theirs[1 : len(ours)]]
        assert list(ours[0]) == list(theirs[0])  # same keys, same order

    def test_hunting_rules_off_omits_the_parameter(self, gib: MockGroupIBTI) -> None:
        gib.set_cursor_feed(ACC, _feed(1))
        _walk(ACC, BASE, 10, apply_hunting_rules=False)
        assert "apply_hunting_rules" not in gib.updated_requests[0][1]

    def test_the_limit_is_clamped_to_the_feed_cap(self, gib: MockGroupIBTI) -> None:
        gib.set_cursor_feed(LEAK, _feed(1))
        _walk(LEAK, BASE, 100)
        assert gib.updated_requests[0][1]["limit"] == "10"


class TestAcrossRuns:
    def test_a_tie_at_the_run_boundary_is_completed_by_the_next_run(self, gib: MockGroupIBTI) -> None:
        records = _feed(*([1] * 4), 4, *([1] * 3))
        gib.set_cursor_feed(ACC, records)
        first, walk = _walk(ACC, BASE, 5, max_records=5)  # one page: 4 singles + the group's first record
        assert len(first) == 5
        top = first[-1]["seqUpdate"]
        assert walk.top == top and walk.boundary_ids == [first[-1]["id"]]
        gib.updated_requests.clear()

        second, _ = _walk(ACC, top, 5, boundary_ids=walk.boundary_ids)

        assert int(gib.updated_requests[0][1]["seqUpdate"]) == top - 1
        assert _ids(first) + _ids(second) == _ids(records)

    def test_without_stored_ids_the_run_resumes_exclusively_as_before(self, gib: MockGroupIBTI) -> None:
        records = _feed(*([1] * 3))
        gib.set_cursor_feed(ACC, records)
        _walk(ACC, records[0]["seqUpdate"], 5)
        assert int(gib.updated_requests[0][1]["seqUpdate"]) == records[0]["seqUpdate"]

    def test_boundary_ids_are_bounded(self, gib: MockGroupIBTI) -> None:
        # Over the bound, nothing is remembered and the walk steps exclusively
        # (keeping the last TIE_SEEN_LIMIT ids made the forgotten ones come back as new on every request).
        records = _feed(TIE_SEEN_LIMIT + 10)
        gib.set_cursor_feed(ACC, records)
        _, walk = _walk(ACC, BASE, 500, max_records=TIE_SEEN_LIMIT + 10)
        assert walk.boundary_ids == []
        records = _feed(TIE_SEEN_LIMIT)
        gib.set_cursor_feed(ACC, records)
        _, walk = _walk(ACC, BASE, 500, max_records=TIE_SEEN_LIMIT)
        assert len(walk.boundary_ids) == TIE_SEEN_LIMIT


class TestStepDown:
    @staticmethod
    def _cap_over(gib: MockGroupIBTI, records_ok: int):
        """Every record weighs the same: a page with more than ``records_ok`` of them is over the cap."""

        def hook(collection: str, params: dict) -> None:
            if collection == LEAK and len(gib._cursor_page(collection, params)["items"]) > records_ok:  # noqa: SLF001
                raise ResponseTooLarge(LEAK, int(params["limit"]), 32 * MIB, 33 * MIB, "size")

        return hook

    def test_an_oversized_page_is_retried_smaller_and_nothing_is_lost(self, gib: MockGroupIBTI) -> None:
        records = _feed(*([1] * 8))
        gib.set_cursor_feed(LEAK, records)
        gib.updated_hook = self._cap_over(gib, 3)
        log = Log()
        got, _ = _walk(LEAK, BASE, 10, log=log)
        assert _ids(got) == _ids(records)
        limits = [int(p["limit"]) for _, p in gib.updated_requests]
        assert limits[:2] == [10, 3]
        assert "safety cap" in log.text("warn") and "page size 3" in log.text("warn")

    def test_the_step_down_starts_below_the_current_page_size(self, gib: MockGroupIBTI) -> None:
        gib.set_cursor_feed(LEAK, _feed(*([1] * 3)))
        gib.updated_hook = self._cap_over(gib, 2)
        _walk(LEAK, BASE, 5)
        assert [int(p["limit"]) for _, p in gib.updated_requests][:3] == [5, 3, 1]

    def test_the_rate_limit_is_kept_between_retries(self, gib: MockGroupIBTI, monkeypatch: pytest.MonkeyPatch) -> None:
        import time

        slept: list[float] = []
        monkeypatch.setattr(time, "sleep", lambda s: slept.append(s))
        gib.set_cursor_feed(LEAK, _feed(*([1] * 3)))
        gib.updated_hook = self._cap_over(gib, 3)
        _walk(LEAK, BASE, 10)
        assert len(slept) >= len(gib.updated_requests) - 1  # every request but the first waited its turn

    def test_a_deadline_stop_ends_the_walk_with_what_was_drained(self, gib: MockGroupIBTI) -> None:
        records = _feed(*([1] * 30))
        gib.set_cursor_feed(LEAK, records)
        calls = {"n": 0}

        def hook(collection: str, params: dict) -> None:
            calls["n"] += 1
            if calls["n"] == 2:
                raise ResponseTooLarge(LEAK, 10, 32 * MIB, 5 * MIB, "deadline")

        gib.updated_hook = hook
        got, walk = _walk(LEAK, BASE, 10)
        assert _ids(got) == _ids(records[:10])
        assert walk.stopped_by_deadline is True
        assert len(gib.updated_requests) == 2  # no step-down on a deadline


class TestSingleRecordOverTheCap:
    @staticmethod
    def _big(gib: MockGroupIBTI, big_id: str):
        def hook(collection: str, params: dict) -> None:
            page = gib._cursor_page(collection, params)  # noqa: SLF001 - the page the server would answer
            if any(r["id"] == big_id for r in page["items"]):
                raise ResponseTooLarge(
                    LEAK, int(params["limit"]), 32 * MIB, 33 * MIB, "size", top_seq=page["seqUpdate"]
                )

        return hook

    def test_it_becomes_one_stub_record_and_the_feed_moves_past_it(self, gib: MockGroupIBTI) -> None:
        records = _feed(*([1] * 6))
        big = records[2]
        gib.set_cursor_feed(LEAK, records)
        gib.updated_hook = self._big(gib, big["id"])
        log = Log()

        got, _ = _walk(LEAK, BASE, 10, log=log)

        stub = [r for r in got if r.get("oversize_skipped")]
        assert len(stub) == 1 and stub[0]["id"] is None and stub[0]["seqUpdate"] == big["seqUpdate"]
        assert [r["id"] for r in got if not r.get("oversize_skipped")] == [r["id"] for r in records if r is not big]
        assert str(big["seqUpdate"]) in log.text("error") and "32 MiB" in log.text("error")
        assert big["id"] not in log.text("error")

    def test_without_the_cursor_in_the_prefix_the_walk_stops_visibly(self, gib: MockGroupIBTI) -> None:
        records = _feed(*([1] * 3))
        gib.set_cursor_feed(LEAK, records)

        def hook(collection: str, params: dict) -> None:
            raise ResponseTooLarge(LEAK, int(params["limit"]), 32 * MIB, 0, "size")  # Content-Length over the cap

        gib.updated_hook = hook
        with pytest.raises(Exception) as raised:
            _walk(LEAK, BASE, 10)
        assert isinstance(getattr(raised.value, "error", raised.value), ResponseTooLarge)


FORUMS = "darkweb/forums"
BREACHED = "compromised/breacheddb"


class TestCursorRulesPerFeed:
    """the walk must advance on what each feed's cursor really is."""

    def test_forums_answers_the_page_minimum_and_two_runs_still_cover_the_feed_once(self, gib: MockGroupIBTI) -> None:
        # Darkweb/forums' top-level seqUpdate is the page MINIMUM; advancing on it re-read the same page forever. The
        # seqUpdates here are unique.
        records = [_rec(n, BASE + 10 * n) for n in range(1, 501)]
        gib.set_cursor_feed(FORUMS, records, top="min")
        first, walk = _walk(FORUMS, BASE, 100, max_records=200)
        sent_first = [int(p["seqUpdate"]) for _, p in gib.updated_requests]
        gib.updated_requests.clear()
        second, _ = _walk(FORUMS, walk.top, 100, boundary_ids=walk.boundary_ids, max_records=1000)  # bounded: no hang
        sent_second = [int(p["seqUpdate"]) for _, p in gib.updated_requests]

        got = _ids(first) + _ids(second)
        assert got == _ids(records)  # every record, once, in order
        assert sent_first == sorted(set(sent_first)) and sent_second == sorted(
            set(sent_second)
        )  # never the same page twice
        assert walk.top == first[-1]["seqUpdate"]  # the saved position is the highest record delivered

    def test_a_forums_tie_straddling_a_page_boundary_loses_nothing(self, gib: MockGroupIBTI) -> None:
        # Forums item seqUpdates are NOT unique live - the walk advances on max(item) - 1 with dedup, so a pair split
        # by the page edge is completed.
        records = [_rec(n, BASE + 10 * n) for n in range(1, 10)]
        records.insert(5, _rec(99, records[4]["seqUpdate"]))  # records 5 and 99 share one position: page 1 ends on 5
        gib.set_cursor_feed(FORUMS, records, top="min")
        got, _ = _walk(FORUMS, BASE, 5, max_records=100)
        assert _ids(got) == _ids(records)

    def test_records_without_seq_update_do_not_loop_at_the_head(self, gib: MockGroupIBTI) -> None:
        # Compromised/breacheddb items carry no seqUpdate: no id is "at the top", so the
        # back-up-one request re-delivered the last record as new until Max records.
        records = [_rec(n, BASE + 10 * n) for n in range(1, 4)]
        gib.set_cursor_feed(BREACHED, records, hide_seq=True)
        got, walk = _walk(BREACHED, BASE, 100, max_records=200)
        assert _ids(got) == _ids(records)
        assert len(gib.updated_requests) <= 2
        gib.updated_requests.clear()

        again, _ = _walk(BREACHED, walk.top, 100, boundary_ids=walk.boundary_ids, max_records=200)  # caught up
        assert again == [] and len(gib.updated_requests) <= 2

    def test_the_breacheddb_empty_end_page_with_cursor_zero_does_not_move_the_saved_position(
        self, gib: MockGroupIBTI
    ) -> None:
        # Live, compromised/breacheddb's empty end page answers top-level seqUpdate 0. The
        # saved position must stay the last non-empty page's, and the next run must start there - not at the backlog.
        records = [_rec(n, BASE + 10 * n) for n in range(1, 5)]
        gib.set_cursor_feed(BREACHED, records, hide_seq=True, empty_top=0)
        walk = FeedWalk(_poller(), BREACHED, BASE, limit=2, log=Log())
        got, last_cursor = drain(iter(walk), raw_items, max_records=100)
        assert _ids(got) == _ids(records)
        assert last_cursor == records[-1]["seqUpdate"] and walk.top == records[-1]["seqUpdate"]
        gib.updated_requests.clear()

        again, _ = _walk(BREACHED, walk.top, 2, boundary_ids=walk.boundary_ids, max_records=100)
        assert again == []
        assert [int(p["seqUpdate"]) for _, p in gib.updated_requests] == [records[-1]["seqUpdate"]]


class TestRestampedBoundaryRecord:
    def test_a_boundary_record_updated_between_runs_is_delivered(self, gib: MockGroupIBTI) -> None:
        # Run 1 ends on X at the top; X is updated (a new seqUpdate) before run 2. Dropping by id alone lost it.
        a, x = _rec(1, BASE + 10), _rec(2, BASE + 20)
        gib.set_cursor_feed(ACC, [a, x])
        first, walk = _walk(ACC, BASE, 10)
        assert _ids(first) == [a["id"], x["id"]] and walk.boundary_ids == [x["id"]]

        y, x_new = _rec(3, BASE + 24), {**x, "seqUpdate": BASE + 25}
        gib.set_cursor_feed(ACC, [a, y, x_new])
        second, _ = _walk(ACC, walk.top, 10, boundary_ids=walk.boundary_ids)

        assert _ids(second) == [y["id"], x["id"]]
        assert second[-1]["seqUpdate"] == BASE + 25


class TestEchoedCursor:
    def test_a_non_empty_page_that_echoes_the_cursor_fails_visibly(self, gib: MockGroupIBTI) -> None:
        # A server echoing seqUpdate walked the cursor backwards on a green run; now nothing is yielded.
        from group_ib_ti.core.errors import UnexpectedResponseError

        gib.set_cursor_feed(ACC, _feed(*([1] * 5)), top="echo")
        with pytest.raises(Exception) as raised:
            _walk(ACC, BASE, 10, max_records=50)  # bounded: the broken walk otherwise goes on forever
        error = getattr(raised.value, "error", raised.value)
        assert isinstance(error, UnexpectedResponseError)
        assert getattr(raised.value, "records", []) == []
        assert len(gib.updated_requests) == 1


class TestOversizedTieMates:
    @staticmethod
    def _big_for(gib: MockGroupIBTI, big_id: str, times: int):
        """The record is over the cap on its first ``times`` reads, then readable (a transient oversize)."""
        left = {"n": times}

        def hook(collection: str, params: dict) -> None:
            page = gib._cursor_page(collection, params)  # noqa: SLF001
            if left["n"] > 0 and any(r["id"] == big_id for r in page["items"]):
                left["n"] -= 1
                raise ResponseTooLarge(
                    LEAK, int(params["limit"]), 32 * MIB, 33 * MIB, "size", top_seq=page["seqUpdate"]
                )

        return hook

    def test_mates_read_under_the_cap_on_the_re_read_are_delivered(self, gib: MockGroupIBTI) -> None:
        # The re-read from position - 1 succeeded, so its records are kept instead of discarded.
        records = _feed(1, 3, 1)  # the group of 3 shares one position; its first record is the big one
        big = records[1]
        gib.set_cursor_feed(LEAK, records)
        gib.updated_hook = self._big_for(gib, big["id"], times=3)  # 10 -> 3 -> 1 over the cap, the re-read is not
        got, _ = _walk(LEAK, BASE, 10)
        real = [r for r in got if not r.get("oversize_skipped")]
        assert _ids(real) == _ids(records)
        assert not any(r.get("oversize_skipped") for r in got)

    def test_a_full_re_read_page_ending_at_the_position_warns_that_mates_may_be_skipped(
        self, gib: MockGroupIBTI
    ) -> None:
        # The re-read page (ids seen + 10) filled up and its last record sits at the oversized position - more
        # mates may follow, and the walk's exclusive step past the position would skip them without a word.
        records = _feed(1, 14, 1)
        big = records[1]
        gib.set_cursor_feed(LEAK, records)
        gib.updated_hook = self._big_for(gib, big["id"], times=3)
        log = Log()
        _walk(LEAK, BASE, 10, log=log)
        assert "may be skipped" in log.text("warn")
        assert str(big["seqUpdate"]) in log.text("warn") and big["id"] not in log.text("warn")

    def test_a_re_read_page_that_holds_the_whole_group_does_not_warn_of_a_skip(self, gib: MockGroupIBTI) -> None:
        records = _feed(1, 3, 1)
        gib.set_cursor_feed(LEAK, records)
        gib.updated_hook = self._big_for(gib, records[1]["id"], times=3)
        log = Log()
        _walk(LEAK, BASE, 10, log=log)
        assert "may be skipped" not in log.text("warn")

    def test_an_oversize_at_the_current_position_keeps_the_ids_already_delivered_there(
        self, gib: MockGroupIBTI
    ) -> None:
        # The first page ends inside a group, delivering its first record; the next
        # request hits the oversized mate at that same position and the re-read succeeds. The remembered ids must keep
        # the record delivered before the oversize, or the next run re-delivers it.
        records = _feed(1, 3)  # the group of 3 shares one position; its second record is the big one
        big = records[2]
        gib.set_cursor_feed(LEAK, records)
        gib.updated_hook = self._big_for(gib, big["id"], times=1)
        first, walk = _walk(LEAK, BASE, 2)  # page 1: records[0], records[1] - ends inside the group
        assert _ids(first) == _ids(records)
        assert set(walk.boundary_ids) == {r["id"] for r in records[1:]}

        gib.updated_hook = None
        second, _ = _walk(LEAK, walk.top, 2, boundary_ids=walk.boundary_ids)
        assert _ids(second) == []  # nothing re-delivered

    def test_a_permanently_oversized_mate_at_the_current_position_is_not_skipped_again_next_run(
        self, gib: MockGroupIBTI
    ) -> None:
        # The record stays over the cap, so the placeholder marks it. Keeping the ids
        # delivered before it made the next run resume from position - 1, meet the same record, step
        # down, re-read and emit the placeholder again - every run. On the placeholder branch the next run resumes past
        # the position.
        records = _feed(1, 3)  # the group of 3 shares one position; its last record is the big one
        big = records[2]
        gib.set_cursor_feed(LEAK, records)
        gib.updated_hook = self._big_for(gib, big["id"], times=10**6)
        first, walk = _walk(LEAK, BASE, 2)
        assert sum(1 for r in first if r.get("oversize_skipped")) == 1

        log = Log()
        second, _ = _walk(LEAK, walk.top, 2, boundary_ids=walk.boundary_ids, log=log)
        assert second == []
        assert log.text("error") == ""

    def test_mates_that_cannot_be_re_read_are_named_in_a_warning(self, gib: MockGroupIBTI) -> None:
        records = _feed(1, 2, 1)
        big = records[1]
        gib.set_cursor_feed(LEAK, records)
        gib.updated_hook = self._big_for(gib, big["id"], times=99)
        log = Log()
        got, _ = _walk(LEAK, BASE, 10, log=log)
        assert sum(1 for r in got if r.get("oversize_skipped")) == 1
        assert "may be skipped" in log.text("warn")


class TestGroupLargerThanRemembered:
    def test_a_group_over_the_remembered_ids_ends_with_the_exclusive_step_not_a_loop(self, gib: MockGroupIBTI) -> None:
        # More records at one position than TIE_SEEN_LIMIT ids remembered - the forgotten
        # ones came back as new on every back-up-one request until Max records, and the next run restarted there.
        records = _feed(TIE_SEEN_LIMIT + 10, 1, 1, 1)
        gib.set_cursor_feed(ACC, records)
        log = Log()
        got, walk = _walk(ACC, BASE, TIE_SEEN_LIMIT + 5, log=log, max_records=1000)  # the page ends inside the group
        ids = _ids(got)
        assert len(ids) == len(set(ids))  # nothing twice
        assert ids[-3:] == _ids(records)[-3:]  # the feed went on past the group
        # The overflow warning itself, not the old "only the last" text; the walk ends at the feed's last record.
        assert "more than the {} the walk remembers".format(TIE_SEEN_LIMIT) in log.text("warn")
        assert "may be skipped" in log.text("warn")
        assert walk.top == records[-1]["seqUpdate"] and walk.boundary_ids == [records[-1]["id"]]


class TestCursorRulesComeFromTheLibrary:
    """``CURSOR_RULES`` is read from ``TICollections.cursor_rule`` - one source for the rule."""

    def test_every_feed_we_walk_has_a_rule_the_walk_implements(self) -> None:
        from ciaops.collections_meta import TICollections

        from group_ib_ti.core import feed

        rules = {name: TICollections.cursor_rule(name) for name in feed.FEED_LIMITS}
        assert set(rules.values()) <= feed.IMPLEMENTED_CURSOR_RULES, (
            rules
        )  # a new library rule needs code in FeedWalk._top_of
        assert feed.CURSOR_RULES == {name: rule for name, rule in rules.items() if rule != "response"}

    def test_forums_is_the_one_feed_that_advances_on_its_highest_item(self) -> None:
        from group_ib_ti.core import feed

        assert feed.CURSOR_RULES == {
            "darkweb/forums": "max_item"
        }  # the expected rule; a library change must be looked at
