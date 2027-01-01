"""With ciaops 3.4.0, the actions' pulls are the library's walk (``TIPoller.create_update_walk``) with its default
paging - the collection's cursor rule, tie-safe paging on the tied collections, a stop on a cursor that cannot move.

What the integration adds on top, pinned here:

- a walk the library stopped (a stalled cursor) is never "read to its end": the pages are kept, the collection is
  partial or not fully searched, the entity is never "not found" because of it (3.2.1 kept requesting the page until the
  page cap; a quiet end would read as a complete answer);
- "a short page is the whole answer" is measured against the page size the library actually sent, and on a tie-safe
  collection only on the first page;
- a tie-safe re-read that fails loses the page it was re-reading (the library's behaviour): the outcome is "not
  searched" or a retried answer, never a false "not found".
"""

from __future__ import annotations

import json

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED

from group_ib_ti.actions import search_compromised_email, search_ti
from group_ib_ti.core import enrichment
from group_ib_ti.core.adapter import GroupIBTIPoller
from group_ib_ti.core.enrichment import STALLED_WHY, _pull
from group_ib_ti.core.errors import DrainInterrupted

from ..common import EntityType
from ..core.product import MockGroupIBTI, load_fixture
from ..fixtures.generate import LOOKUP_EMAIL, LOOKUP_IP
from .enrich_helpers import FakeClock, entity, run, run_with_global_search

pytestmark = pytest.mark.usefixtures("search_path_only")

BASE = 1_700_000_000_000_000
OTHER_IP = "203.0.113.77"
DEFACE = "attacks/deface"  # not tie-safe; the library sends 100 where the integration asks for up to 500
CNC = "malware/cnc"  # tie-safe by the library's table


def _rec(n: int, value: str = OTHER_IP) -> dict:
    return {"id": f"rec-{n:04d}", "seqUpdate": BASE + n, "url": f"http://{value}/index.html", "cnc": value}


def _page(records: list[dict], top: int | None = None) -> dict:
    return {"count": len(records), "items": records, "seqUpdate": top if top is not None else records[-1]["seqUpdate"]}


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [
        {"apiPath": path, "count": count, "label": path, "link": f"https://tap.example.invalid/{path}"}
        for path, count in pairs
    ]


def _poller() -> GroupIBTIPoller:
    return GroupIBTIPoller(
        username="analyst@example.com", api_key="synthetic-key", api_url="https://tap.group-ib.com/api/v2/"
    )


def _asked(gib: MockGroupIBTI, collection: str) -> list[dict]:
    return [params for name, params in gib.updated_requests if name == collection]


def _stalled_pages(first: list[dict], second: list[dict]) -> list[dict]:
    """Two pages, the second answering the cursor it was asked with - the stall the library stops on."""
    top = first[-1]["seqUpdate"]
    return [_page(first, top), _page(second, top)]


class TestAStalledWalkIsNeverTheEndOfTheFeed:
    def test_search_ti_nothing_matched_the_collection_is_not_fully_searched_and_the_entity_pending(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 2)
        gib.set_search_result(LOOKUP_IP, _hits((DEFACE, 4)))
        gib.set_updated_pages(DEFACE, _stalled_pages([_rec(1), _rec(2)], [_rec(3), _rec(4)]))

        run_with_global_search(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        result = action_output.results.json_output.json_result
        assert len(_asked(gib, DEFACE)) == 2  # the library stops on the repeated cursor; 3.2.1 paged to the page cap
        assert result["summary"]["pending"] == [LOOKUP_IP]  # unknown, never "not found"
        assert result["entities"] == []
        # The pending reason names the class (the slug stripped, as for every "could not be searched" class).
        assert f"{STALLED_WHY} after 2 page(s) before any matching record" in action_output.results.output_message

    def test_search_ti_records_kept_before_the_stall_are_partial(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 2)
        gib.set_search_result(LOOKUP_IP, _hits((DEFACE, 4)))
        gib.set_updated_pages(DEFACE, _stalled_pages([_rec(1, LOOKUP_IP), _rec(2)], [_rec(3), _rec(4)]))

        run_with_global_search(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": "5"})

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        item = entity(action_output)
        assert item["found"] is True
        assert any(n.startswith(f"partial: {DEFACE} {STALLED_WHY} after 2 page(s)") for n in item["notes"]), item[
            "notes"
        ]

    def test_a_short_page_that_stalls_is_still_not_the_end_when_its_count_says_there_is_more(
        self, gib: MockGroupIBTI
    ) -> None:
        # Page 2 is short (1 of 2), answers the cursor it was asked with, and its own `count` is above its rows -
        # the short-page rule must not call it whole. A page whose count equals its rows IS the whole answer, see the
        # class below.
        first, second = _stalled_pages([_rec(1), _rec(2)], [_rec(3)])
        second["count"] = 7
        gib.set_updated_pages(DEFACE, [first, second])
        pull = _pull(
            _poller(),
            DEFACE,
            f'"{LOOKUP_IP}"',
            5,
            mask=False,
            keep=lambda r: False,
            tolerate=enrichment._per_collection_refusal,
        )  # noqa: SLF001
        assert (
            pull.exhausted is False and pull.truncated is True and pull.refused_why == STALLED_WHY and pull.pages == 2
        )

    def test_search_compromised_email_a_repeated_cursor_leaves_the_entity_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The fixture page served three times as it is: every page repeats one cursor.
        page = json.loads(
            json.dumps(load_fixture("updated_compromised_account_group_page.json")).replace(
                "user-1@example.invalid", "user-7@example.invalid"
            )
        )
        gib.set_search_result(f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 9}])
        page["count"] = (
            # premise: the page says more exists than it carries - a short page that is the whole answer ends
            # the pull
            9
        )
        gib.set_updated_pages("compromised/account_group", [page, page, page])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        result = action_output.results.json_output.json_result
        assert len(gib.updated_requests) == 2
        assert result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert result["entities"] == [] and STALLED_WHY in action_output.results.output_message

    def test_a_pull_nobody_tolerates_fails_visibly(self, gib: MockGroupIBTI) -> None:
        # Enrich IoC and Search CVE read `.records` only: a quiet end there would be a complete-looking answer.
        pages = _stalled_pages([_rec(1), _rec(2)], [_rec(3), _rec(4)])
        for page in pages:
            page["count"] = 9  # premise: more exists than the page carries
        gib.set_updated_pages(DEFACE, pages)
        with pytest.raises(DrainInterrupted) as raised:
            _pull(_poller(), DEFACE, f'"{LOOKUP_IP}"', 50, mask=False)
        assert raised.value.transport == "stalled" and raised.value.portions == 2 and len(raised.value.records) == 4
        assert "cursor did not advance" in str(raised.value) and LOOKUP_IP not in str(raised.value)

    def test_a_stall_after_the_bound_was_reached_is_not_asked_about(self, gib: MockGroupIBTI) -> None:
        gib.set_updated_pages(DEFACE, _stalled_pages([_rec(1), _rec(2)], [_rec(3), _rec(4)]))
        pull = _pull(_poller(), DEFACE, f'"{LOOKUP_IP}"', 2, mask=False)
        assert len(pull.records) == 2 and pull.truncated is False


class TestAWholeShortPageEndsThePullEvenWhenItsCursorCannotMove:
    """`ioc/primary` searched by a file
    hash without a cursor answers its one record with top-level `seqUpdate` 0. The library ends the walk there (a
    cursor that cannot move). A page shorter than the size sent, whose `count` is not above its rows, is the whole
    answer whatever its cursor says: the pull is complete - not partial, and not a failed Enrich IoC."""

    IOC = "ioc/primary"

    def test_the_record_is_found_and_the_pull_is_exhausted(self, gib: MockGroupIBTI) -> None:
        gib.set_updated_pages(self.IOC, [_page([_rec(1, LOOKUP_IP)], 0)])
        pull = _pull(_poller(), self.IOC, f'"{LOOKUP_IP}"', 50, mask=False, tolerate=enrichment._per_collection_refusal)  # noqa: SLF001
        assert (
            len(pull.records) == 1 and pull.exhausted is True and pull.truncated is False and pull.refused_why is None
        )
        assert len(_asked(gib, self.IOC)) == 1  # no second request: 3.2.1 asked again with seqUpdate=0

    def test_a_pull_nobody_tolerates_does_not_fail(self, gib: MockGroupIBTI) -> None:
        # Enrich IoC's path: no `tolerate`. A found hash must not end the action FAILED.
        gib.set_updated_pages(self.IOC, [_page([_rec(1, LOOKUP_IP)], 0)])
        pull = _pull(_poller(), self.IOC, f'"{LOOKUP_IP}"', 50, mask=False)
        assert len(pull.records) == 1 and pull.exhausted is True

    def test_a_short_later_page_that_repeats_its_cursor_is_the_end_too(self, gib: MockGroupIBTI) -> None:
        gib.set_updated_pages(DEFACE, _stalled_pages([_rec(1), _rec(2)], [_rec(3)]))
        pull = _pull(
            _poller(),
            DEFACE,
            f'"{LOOKUP_IP}"',
            5,
            mask=False,
            keep=lambda r: False,
            tolerate=enrichment._per_collection_refusal,
        )  # noqa: SLF001
        assert pull.exhausted is True and pull.truncated is False and pull.refused_why is None and pull.pages == 2

    def test_a_full_page_with_cursor_zero_is_still_a_stall(
        self, monkeypatch: pytest.MonkeyPatch, gib: MockGroupIBTI
    ) -> None:
        # Two records at page size 2: the page is full, more may exist, and the cursor cannot move - not the end.
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 2)
        gib.set_updated_pages(DEFACE, [_page([_rec(1), _rec(2)], 0)])
        pull = _pull(
            _poller(),
            DEFACE,
            f'"{LOOKUP_IP}"',
            5,
            mask=False,
            keep=lambda r: False,
            tolerate=enrichment._per_collection_refusal,
        )  # noqa: SLF001
        assert pull.exhausted is False and pull.refused_why == STALLED_WHY


class TestAShortPageIsMeasuredAgainstTheSizeSent:
    @pytest.fixture
    def clock(self, monkeypatch: pytest.MonkeyPatch, gib: MockGroupIBTI) -> FakeClock:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        gib.on_updated = clock.ticker(10)  # every feed request costs 10 s
        return clock

    def test_a_full_page_at_the_librarys_limit_is_not_the_whole_answer(
        self, clock: FakeClock, gib: MockGroupIBTI
    ) -> None:
        # The integration asks deface for 500, the library sends 100: a page of 100 is full. Cut by the deadline right
        # after it, the pull is truncated - it read as exhausted when the rule compared against 500.
        gib.set_updated_pages(DEFACE, [_page([_rec(n) for n in range(1, 101)]), _page([_rec(200, LOOKUP_IP)])])
        pull = _pull(_poller(), DEFACE, f'"{LOOKUP_IP}"', 5, mask=False, keep=lambda r: False, deadline=clock() + 5)
        assert _asked(gib, DEFACE)[0]["limit"] == "100"
        assert pull.pages == 1 and pull.exhausted is False and pull.truncated is True

    def test_a_page_below_the_librarys_limit_is_the_whole_answer(self, clock: FakeClock, gib: MockGroupIBTI) -> None:
        gib.set_updated_pages(DEFACE, [_page([_rec(n) for n in range(1, 100)])])
        pull = _pull(_poller(), DEFACE, f'"{LOOKUP_IP}"', 5, mask=False, keep=lambda r: False, deadline=clock() + 5)
        assert pull.pages == 1 and pull.exhausted is True and pull.truncated is False

    def test_a_short_first_page_of_a_tie_safe_collection_is_the_whole_answer(
        self, clock: FakeClock, gib: MockGroupIBTI
    ) -> None:
        gib.set_cursor_feed(CNC, [_rec(1)])
        pull = _pull(_poller(), CNC, f'"{LOOKUP_IP}"', 5, mask=False, keep=lambda r: False, deadline=clock() + 5)
        assert pull.pages == 1 and pull.exhausted is True and pull.truncated is False

    def test_a_later_page_of_a_tie_safe_collection_is_not_judged_by_its_length(
        self, monkeypatch: pytest.MonkeyPatch, clock: FakeClock, gib: MockGroupIBTI
    ) -> None:
        # Pages of 2 over five records: page 2 is asked from below the boundary, comes back full (r2, r3) and is
        # delivered without r2 - one record, which looks short. The feed is not exhausted (r4, r5 remain).
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 2)
        gib.set_cursor_feed(CNC, [_rec(n) for n in range(1, 6)])
        pull = _pull(_poller(), CNC, f'"{LOOKUP_IP}"', 5, mask=False, keep=lambda r: False, deadline=clock() + 15)
        assert pull.pages == 2 and pull.exhausted is False and pull.truncated is True

    def test_a_short_later_page_of_a_tie_safe_collection_that_repeats_its_cursor_is_still_a_stall(
        self, monkeypatch: pytest.MonkeyPatch, gib: MockGroupIBTI
    ) -> None:
        # The whole-short-page rule - a short page whose `count` is not above its rows is the whole answer even
        # when its cursor cannot move - holds on page 1 only where the library pages tie-safe: a later page has the
        # records already delivered dropped, so its length says nothing. Page 2 here is short (1 of 2), its count
        # equals its rows, and it answers the cursor it was asked with: still "stopped paging", never the end.
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 2)
        gib.set_updated_pages(CNC, [_page([_rec(1), _rec(2)]), _page([_rec(3)], BASE + 1)])
        pull = _pull(
            _poller(),
            CNC,
            f'"{LOOKUP_IP}"',
            5,
            mask=False,
            keep=lambda r: False,
            tolerate=enrichment._per_collection_refusal,
        )  # noqa: SLF001
        assert _asked(gib, CNC)[1]["seqUpdate"] == str(
            BASE + 1
        )  # asked from below the boundary - and answered with that cursor
        assert (
            pull.pages == 2 and pull.exhausted is False and pull.truncated is True and pull.refused_why == STALLED_WHY
        )

    def test_a_tie_safe_walk_read_to_its_end_is_exhausted_and_delivers_every_record_once(
        self, monkeypatch: pytest.MonkeyPatch, gib: MockGroupIBTI
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 2)
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP_PAGES", 50)
        gib.set_cursor_feed(CNC, [_rec(n, LOOKUP_IP) for n in range(1, 6)])
        pull = _pull(_poller(), CNC, f'"{LOOKUP_IP}"', 50, mask=False, keep=lambda r: True)
        assert [r["id"] for r in pull.records] == [f"rec-{n:04d}" for n in range(1, 6)]
        assert pull.exhausted is True and pull.truncated is False


class TestATieSafeReReadThatFails:
    """malware/cnc, pages of 1: the first page is full and one cursor position, so the library reads it again with
    ``limit=2`` before delivering it. A failure on that re-read discards the page (the library's behaviour)."""

    def test_a_403_on_the_re_read_is_not_searched_never_not_found(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 1)
        gib.set_search_result(LOOKUP_IP, _hits((CNC, 1)))
        gib.set_cursor_feed(CNC, [_rec(1, LOOKUP_IP)])
        gib.fail("updated", 403, {"code": 403, "message": "Forbidden"}, after=1, times=1)

        run_with_global_search(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": "5"})

        result = action_output.results.json_output.json_result
        assert [p["limit"] for p in _asked(gib, CNC)] == ["1"] and gib.calls(
            "updated"
        ) == 2  # the page, then its re-read (refused)
        assert result["summary"]["pending"] == [LOOKUP_IP] and result["entities"] == []
        message = action_output.results.output_message
        assert "HTTP 403" in message and "not searched" in message

    def test_a_400_on_the_re_read_is_retried_and_the_answer_is_the_retrys(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 1)
        gib.set_search_result(LOOKUP_IP, _hits((CNC, 1)))
        gib.set_cursor_feed(CNC, [_rec(1, LOOKUP_IP)])
        gib.fail("updated", 400, "", after=1, times=1)

        run_with_global_search(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": "5"})

        item = entity(action_output)
        assert item["found"] is True and [r["id"] for r in item["records"][CNC]] == ["rec-0001"]
        assert action_output.results.json_output.json_result["summary"]["pending"] == []
