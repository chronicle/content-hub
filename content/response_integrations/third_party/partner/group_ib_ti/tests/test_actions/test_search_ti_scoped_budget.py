"""Search TI: the scoped collection (``attacks/ddos``) under the time budget, the page cap and refusals.

The time budget ending *inside* the paging of ``attacks/ddos`` (a full page with no whole-value record, no time
for the next) is a failed scoped collection - alone on the list the run ends FAILED "(time budget)", with other
collections its row reads "not searched" and nothing is pending. The same for the page cap. The scoped
collection *answered* (empty) while every other listed collection answered 403/404 - something was examined, so the
entity is done with the scoped not-found sentence, not the licence failure; scoped *failed* + the rest refused stays
unknown. The YAML description and the release note name the temporary account-wide block.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import search_ti
from group_ib_ti.core import enrichment

from ..common import EntityType, note_is
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..fixtures.generate import LOOKUP_IP
from .enrich_helpers import FakeClock, deadline_in, entity, run
from .test_search_ti_failed_pulls import DDOS, NOTHING_AVAILABLE, ONLY_DDOS, fail_ddos
from .test_search_ti_targets import asked, insight, rows

ROOT = Path(__file__).resolve().parents[2]
DDOS_AND_CNC = {"Collections": "attacks/ddos, malware/cnc"}
SCOPED_NOT_FOUND = f"Group-IB TI: IP {LOOKUP_IP} not found in attacks/ddos (searched within your hunting rules)."
BLOCK_WORDS = "temporary account-wide block"


def token_only_page(n: int, size: int = 10) -> dict:
    """A full page whose records hold the value only inside a longer token - none carries it whole."""
    items = [
        {
            "id": f"ddos-{n:02d}-{i:02d}",
            "seqUpdate": 1_700_000_000_000_000 + 100 * n + i,
            "target": {"ipv4": {"ip": f"{LOOKUP_IP}0"}},
        }
        for i in range(size)
    ]
    return {"count": 5000, "items": items, "seqUpdate": items[-1]["seqUpdate"]}


def full_pages(gib: MockGroupIBTI, monkeypatch: pytest.MonkeyPatch, pages: int) -> None:
    monkeypatch.setattr(
        "group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 10
    )  # pages of 10 are full: the feed is not exhausted
    gib.set_updated_pages(DDOS, [token_only_page(n) for n in range(pages)])


def slow_clock(gib: MockGroupIBTI, monkeypatch: pytest.MonkeyPatch, seconds: float) -> None:
    clock = FakeClock()
    monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
    monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
    gib.on_updated = clock.ticker(seconds)


class TestBudgetCutInsideTheScopedPull:
    def test_alone_on_the_list_the_run_fails_naming_the_time_budget(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # ONE entity: page 1 is full and holds no whole-value record, the slice ends before page 2.
        full_pages(gib, monkeypatch, 3)
        slow_clock(gib, monkeypatch, 70)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ONLY_DDOS, input_context=deadline_in(100))

        results = action_output.results
        assert len(gib.updated_requests) == 1  # the cut happened inside the pull, not before it
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert results.output_message == enrichment.SEARCH_SCOPED_FAILED.format(DDOS, "time budget")
        assert (
            results.output_message
            == "Search TI: attacks/ddos - the only collection on the list - could not be searched (time budget): run "
            "the action again."
        )
        body = results.json_output.json_result
        assert body["summary"]["pending"] == [LOOKUP_IP] and body["entities"] == [] and platform.insights == []

    def test_with_another_collection_before_it_the_row_says_not_searched_and_nothing_is_pending(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # malware/cnc answers (empty) first; the slice then ends inside the paging of attacks/ddos.
        full_pages(gib, monkeypatch, 3)
        slow_clock(gib, monkeypatch, 40)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], DDOS_AND_CNC, input_context=deadline_in(100))

        results = action_output.results
        item = entity(action_output)
        assert asked(gib) == ["malware/cnc", DDOS]
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        assert insight(platform) == f"Group-IB TI: IP {LOOKUP_IP} not found in 1 collection searched: malware/cnc."
        assert rows(item)[DDOS]["status"] == "not searched"
        assert item["notes"] == [enrichment.SCOPED_FAILED_NOTE.format(DDOS, "time budget")]


class TestPageCapOnTheScopedPull:
    def test_with_another_collection_the_entity_is_done_and_ddos_is_not_counted(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP_PAGES", 2)
        full_pages(gib, monkeypatch, 5)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], DDOS_AND_CNC)

        results = action_output.results
        item = entity(action_output)
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        assert insight(platform) == f"Group-IB TI: IP {LOOKUP_IP} not found in 1 collection searched: malware/cnc."
        assert rows(item)[DDOS]["status"] == "not searched"
        assert item["notes"] == [enrichment.SCOPED_FAILED_NOTE.format(DDOS, "page cap")]
        assert "ddos" not in results.output_message

    def test_alone_on_the_list_the_run_fails_naming_the_page_cap(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP_PAGES", 2)
        full_pages(gib, monkeypatch, 5)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ONLY_DDOS)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert results.output_message == enrichment.SEARCH_SCOPED_FAILED.format(DDOS, "page cap")
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP] and platform.insights == []


class TestScopedAnsweredWhileTheRestRefused:
    @pytest.mark.parametrize(("status", "words"), [(404, "not available at this API (HTTP 404)"), (403, "not granted")])
    def test_ddos_empty_and_the_other_refused_is_done_with_the_scoped_sentence(
        self, status, words, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.granted_collections = [
            {"collection": DDOS}
        ]  # readable, and it does not name malware/cnc: its 403 is settled
        gib.fail_collection("malware/cnc", status)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], DDOS_AND_CNC)

        results = action_output.results
        item = entity(action_output)
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert (
            results.output_message != NOTHING_AVAILABLE and results.json_output.json_result["summary"]["pending"] == []
        )
        assert item["found"] is False and insight(platform).startswith(SCOPED_NOT_FOUND)
        assert rows(item)[DDOS]["status"] == "searched within your hunting rules"
        assert rows(item)["malware/cnc"]["status"] == words  # the refused collection stays in the JSON

    def test_ddos_empty_and_a_granted_collection_refusing_is_that_collection_s_failure(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # A 403 on a collection the grant list names is unanswered - pending by its class, never the licence
        # message.
        gib.fail_collection("malware/cnc", 403)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], DDOS_AND_CNC)

        results = action_output.results
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP] and platform.insights == []
        assert results.output_message != NOTHING_AVAILABLE and "every one answered" not in results.output_message
        assert "HTTP 403" in results.output_message

    @pytest.mark.parametrize("how", ["403", "404"])
    def test_ddos_refused_and_the_other_refused_is_the_nothing_available_failure(
        self, how, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        fail_ddos(gib, how)
        gib.fail_collection("malware/cnc", 404)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], DDOS_AND_CNC)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.output_message == NOTHING_AVAILABLE
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP] and platform.insights == []

    @pytest.mark.parametrize(("how", "reason"), [("503", "HTTP 503"), ("drop", "connection"), ("timeout", "timeout")])
    def test_ddos_failed_and_the_other_refused_nothing_was_examined(
        self, how, reason, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        fail_ddos(gib, how)
        gib.fail_collection("malware/cnc", 404)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], DDOS_AND_CNC)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert results.output_message == enrichment.SEARCH_UNEXAMINED.format(DDOS, reason)
        assert results.output_message == (
            f"Search TI: nothing on the list could be searched - attacks/ddos could not be searched ({reason}) and "
            f"every other "
            "collection answered HTTP 403 or 404: run the action again; if it repeats, check the account's licence and "
            "the API URL."
        )
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP] and platform.insights == []
        assert LOOKUP_IP not in results.output_message and "synthetic" not in results.output_message


class TestDocsNameTheBlock:
    def test_the_action_description_names_the_account_wide_block(self) -> None:
        from ..common import full_description

        description = full_description("Search TI")
        at = description.index("no collection on the list is available to this account")
        assert BLOCK_WORDS in description[at : at + 420]
        short = yaml.safe_load((ROOT / "actions" / "search_ti.yaml").read_text(encoding="utf-8"))["description"]
        assert "temporary account-wide block" in short  # the short form (build limit) still names it

    def test_the_release_note_names_the_account_wide_block(self) -> None:
        # The note is looked up by its subject, not taken as [0].
        (note,) = [
            n
            for n in yaml.safe_load((ROOT / "docs/release_notes_full.yaml").read_text(encoding="utf-8"))
            if note_is(n, "search-ti-direct")
        ]
        at = note["description"].index("no collection on the list is available to this account")
        assert BLOCK_WORDS in note["description"][at - 200 : at + 420]
