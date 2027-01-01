"""The entity's time budget ending right *before* ``attacks/ddos`` (on the entity's own list, never started) is a
failed scoped collection like a cut inside the pull - its row reads "not searched" with the one fixed note, and when
every other listed collection answered 403/404 the run does not claim "every one answered HTTP 403 or 404".
The YAML and the README row state the ddos rule as the code applies it. The
docs say which results a failed run keeps, and one test pins the current behaviour - the entity being searched when a
target fails the run keeps nothing (it is listed as pending).
"""

from __future__ import annotations

from pathlib import Path

import pytest
import requests
import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import search_ti
from group_ib_ti.core import enrichment
from group_ib_ti.core.enrichment import PARAM_GLOBAL_SEARCH

from ..common import EntityType, full_description, note_is
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..fixtures.generate import LOOKUP_DOMAIN, LOOKUP_HASHES, LOOKUP_IP
from .enrich_helpers import FakeClock, deadline_in, entity, run
from .test_search_ti_failed_pulls import DDOS, NOTHING_AVAILABLE, hit
from .test_search_ti_targets import asked, insight, rows, serve

ROOT = Path(__file__).resolve().parents[2]
CNC_THEN_DDOS = {"Collections": "malware/cnc, attacks/ddos"}


def spend_the_slice_on_the_first_request(gib: MockGroupIBTI, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock()
    monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
    monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
    gib.on_updated = clock.ticker(70)


def flat(text: str) -> str:
    return " ".join(text.split())


def definition() -> dict:
    return yaml.safe_load((ROOT / "actions" / "search_ti.yaml").read_text(encoding="utf-8"))


def search_ti_note() -> str:
    notes = yaml.safe_load((ROOT / "docs/release_notes_full.yaml").read_text(encoding="utf-8"))
    return flat(next(n["description"] for n in notes if note_is(n, "search-ti-direct")))


class TestBudgetSpentRightBeforeTheScopedCollection:
    def test_the_rest_refused_is_not_the_every_one_answered_403_or_404_message(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # malware/cnc answers 404 and spends the slice; attacks/ddos - on the list - is never asked.
        spend_the_slice_on_the_first_request(gib, monkeypatch)
        gib.fail_collection("malware/cnc", 404)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], CNC_THEN_DDOS, input_context=deadline_in(100))

        results = action_output.results
        assert asked(gib) == ["malware/cnc"]
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert results.output_message != NOTHING_AVAILABLE and "every one answered" not in results.output_message
        assert results.output_message == enrichment.SEARCH_UNEXAMINED.format(DDOS, "time budget")
        body = results.json_output.json_result
        assert body["summary"]["pending"] == [LOOKUP_IP] and platform.insights == []

    def test_the_rest_answered_the_row_says_not_searched_and_nothing_is_pending(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # malware/cnc answers (empty) and spends the slice: the entity is done, ddos is not counted.
        spend_the_slice_on_the_first_request(gib, monkeypatch)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], CNC_THEN_DDOS, input_context=deadline_in(100))

        results = action_output.results
        item = entity(action_output)
        assert asked(gib) == ["malware/cnc"]
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        assert insight(platform) == f"Group-IB TI: IP {LOOKUP_IP} not found in 1 collection searched: malware/cnc."
        assert (
            rows(item)[DDOS]["status"] == "not searched"
            and rows(item)[DDOS]["pulled"] is False
            and rows(item)[DDOS]["records"] == 0
        )
        assert item["notes"] == [enrichment.SCOPED_FAILED_NOTE.format(DDOS, "time budget")]
        assert "ddos" not in results.output_message

    def test_on_the_default_list_the_cut_names_ddos_in_its_row_only(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # The default IP list cut after its first collection: the budget note and the insight still never name ddos.
        spend_the_slice_on_the_first_request(gib, monkeypatch)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context=deadline_in(100))

        item = entity(action_output)
        assert asked(gib) == ["ioc/primary"]
        assert rows(item)[DDOS]["status"] == "not searched"
        assert enrichment.SCOPED_FAILED_NOTE.format(DDOS, "time budget") in item["notes"]
        assert all(
            DDOS not in note
            for note in item["notes"]
            if note != enrichment.SCOPED_FAILED_NOTE.format(DDOS, "time budget")
        )
        assert "ddos" not in insight(platform)

    def test_a_ddos_named_only_by_global_search_stays_hidden(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # A hash list holds no attacks/ddos - /search naming it never gives it a row or a note.
        sha256 = LOOKUP_HASHES["sha256"]
        gib.set_search_result(sha256, [hit(DDOS, 3)])

        run(search_ti, [create_entity(sha256, EntityType.FILEHASH)], {PARAM_GLOBAL_SEARCH: "true"})

        item = entity(action_output)
        assert DDOS not in rows(item) and all(DDOS not in note for note in item["notes"])
        assert platform.insights == [] or "ddos" not in insight(platform)


class TestAFailedTargetDropsTheEntityInProgress:
    def test_the_entity_being_searched_is_not_in_the_result_the_finished_ones_are(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        """This pins the behaviour the docs state."""
        serve(gib, "domain", "attacks/phishing_group")  # entity 1 finishes, found
        serve(gib, "ip", "ioc/primary")  # entity 2 finds a record ...
        gib._collection_faults["suspicious_ip/scanner"] = [
            requests.exceptions.ReadTimeout("synthetic read timeout"),
            None,
            None,
        ]  # ... then a target times out

        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.DOMAIN), create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "did not answer within the SDK timeout" in results.output_message
            and "Results for 1 of 2 entities were kept" in results.output_message
        )
        body = results.json_output.json_result
        assert [e["value"] for e in body["entities"]] == [LOOKUP_DOMAIN]
        assert body["summary"]["pending"] == [
            LOOKUP_IP
        ]  # named as pending; its ioc/primary record and reports are gone
        assert len(platform.insights) == 1


class TestDocs:
    def test_the_action_description_states_the_ddos_rule_as_the_code_applies_it(self) -> None:
        text = flat(full_description("Search TI"))
        assert "the time budget" in text and "the page cap" in text
        assert "the only collection on the list" in text
        assert "nothing on the list could be searched" in text  # Failed while every other one answered 403/404
        assert "is reported only when it holds a record" not in text
        assert "named in the insight only when it holds a record" in text
        assert "not found in attacks/ddos (searched within your hunting rules)" in text

    def test_the_create_insight_parameter_names_the_scoped_not_found_sentence(self) -> None:
        text = flat(next(p["description"] for p in definition()["parameters"] if p["name"] == "Create insight"))
        assert "not found in attacks/ddos (searched within your hunting rules)" in text

    def test_the_readme_row_states_the_ddos_rule(self) -> None:
        readme = flat((ROOT / "README.md").read_text(encoding="utf-8"))
        assert "is reported only when it kept a record and never leaves an entity pending" not in readme
        assert "nothing on the list could be searched" in readme

    def test_the_release_note_names_the_unexamined_outcome_and_does_not_say_nothing_removed(self) -> None:
        note = search_ti_note()
        assert "nothing on the list could be searched" in note
        assert "nothing removed" not in note

    @pytest.mark.parametrize("where", ["yaml", "readme", "note"])
    def test_the_docs_say_which_results_a_failed_run_keeps(self, where: str) -> None:
        text = {
            "yaml": flat(full_description("Search TI")),
            "readme": flat((ROOT / "README.md").read_text(encoding="utf-8")),
            "note": search_ti_note(),
        }[where]
        assert "the entity being searched when the run failed keeps nothing of what it had found" in text
        if where == "yaml":
            assert "the results obtained so far kept" not in text
