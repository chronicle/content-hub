"""Search TI when a pull fails, is refused or runs out of time.

``attacks/ddos`` alone on the list and its request failed is never "not found in 0 collections" - the entity is
pending and a run where that is every entity ends FAILED; alone and answering empty it reads "not found in
attacks/ddos (searched within your hunting rules)". With another collection on the list, a failed ``attacks/ddos``
stays a "not searched" row. A pull that ``/search`` caused and that failed the run is never counted as searched. A
refusal followed by a spent time budget is the time-budget outcome, not the licence message. The "nothing available"
message names the temporary account-wide block. The YAML names a wrong-shaped ``/search`` answer.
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

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..fixtures.generate import LOOKUP_IP
from .enrich_helpers import FakeClock, deadline_in, entity, run
from .test_search_ti_targets import IP_TARGETS, asked, insight, rows, serve

ROOT = Path(__file__).resolve().parents[2]
ON = {PARAM_GLOBAL_SEARCH: "true"}
DDOS = "attacks/ddos"
ONLY_DDOS = {"Collections": DDOS}
BLOCK = " Or a temporary account-wide block after many requests - wait a few minutes and run the action again."
NOTHING_AVAILABLE = (
    "Search TI: no collection on the list is available to this account (every one answered HTTP 403 or 404): check the "
    "account's licence and the API URL, or name collections this account is granted in Collections - Ping lists them."
    + BLOCK
)


def fail_ddos(gib: MockGroupIBTI, how: str) -> None:
    if how == "drop":
        gib.drop_collection(DDOS)
    elif how == "timeout":
        gib._collection_faults[DDOS] = [requests.exceptions.ReadTimeout("synthetic read timeout"), None, None]
    else:
        gib.fail_collection(DDOS, int(how))


def hit(path: str, count: int) -> dict:
    return {"apiPath": path, "count": count, "label": path, "link": f"https://tap.group-ib.com/{path}"}


class TestDdosAloneOnTheList:
    @pytest.mark.parametrize(("how", "reason"), [("503", "HTTP 503"), ("drop", "connection"), ("timeout", "timeout")])
    def test_alone_and_failed_the_run_fails_naming_the_class(
        self, how, reason, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        fail_ddos(gib, how)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ONLY_DDOS)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert (
            results.output_message
            == f"Search TI: attacks/ddos - the only collection on the list - could not be searched ({reason}): run the "
            f"action again."
        )
        assert results.output_message == enrichment.SEARCH_SCOPED_FAILED.format(DDOS, reason)
        body = results.json_output.json_result
        assert body["summary"]["pending"] == [LOOKUP_IP] and body["entities"] == [] and platform.insights == []
        assert "synthetic" not in results.output_message and LOOKUP_IP not in results.output_message

    @pytest.mark.parametrize("status", [403, 404])
    def test_alone_and_refused_is_the_nothing_available_failure(
        self, status, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail_collection(DDOS, status)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ONLY_DDOS)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.output_message == NOTHING_AVAILABLE
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP] and platform.insights == []

    def test_alone_and_cut_by_the_time_window_is_never_not_found(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # ONE entity, so the run reaches the cut: page 1 is full without a whole-value record and the slice ends before
        # page 2 (see test_search_ti_scoped_budget for the texts).
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 10)
        gib.on_updated = clock.ticker(70)
        page = [
            {"id": f"ddos-{i:02d}", "seqUpdate": 1_700_000_000_000_000 + i, "target": {"ipv4": {"ip": f"{LOOKUP_IP}0"}}}
            for i in range(10)
        ]
        gib.set_updated_pages(DDOS, [{"count": 5000, "items": page, "seqUpdate": page[-1]["seqUpdate"]}] * 3)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ONLY_DDOS, input_context=deadline_in(100))

        results = action_output.results
        assert len(gib.updated_requests) == 1 and results.execution_state.value == EXECUTION_STATE_FAILED
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP] and platform.insights == []
        assert "(time budget)" in results.output_message and "not found" not in results.output_message

    def test_only_some_entities_affected_they_are_pending_and_the_run_completes(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail_collection(DDOS, 503, times=1)

        run(
            search_ti,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("198.51.100.77", EntityType.ADDRESS)],
            ONLY_DDOS,
        )

        results = action_output.results
        body = results.json_output.json_result
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and body["summary"]["pending"] == [LOOKUP_IP]
        assert [item["value"] for item in body["entities"]] == ["198.51.100.77"]
        assert (
            "attacks/ddos - the only collection on its list - could not be searched (HTTP 503)"
            in results.output_message
        )

    def test_alone_and_empty_names_the_collection_not_zero_collections(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ONLY_DDOS)

        results = action_output.results
        item = entity(action_output)
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.result_value is False
            and item["found"] is False
        )
        assert (
            insight(platform)
            == f"Group-IB TI: IP {LOOKUP_IP} not found in attacks/ddos (searched within your hunting rules)."
        )
        assert rows(item)[DDOS]["status"] == "searched within your hunting rules" and item["notes"] == []

    @pytest.mark.parametrize("how", ["503", "403", "404", "drop", "timeout"])
    def test_a_failed_ddos_stays_not_searched_with_another_collection_on_the_list(
        self, how, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        fail_ddos(gib, how)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": "attacks/ddos, malware/cnc"})

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        assert insight(platform) == f"Group-IB TI: IP {LOOKUP_IP} not found in 1 collection searched: malware/cnc."
        assert rows(entity(action_output))[DDOS]["status"] == "not searched" and "ddos" not in results.output_message

    def test_alone_and_found_is_a_find(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", DDOS)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ONLY_DDOS)

        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and entity(action_output)["found"] is True
        )
        assert "is in 1 collection: attacks/ddos" in insight(platform)


class TestAFailedExtraPullIsNotSearched:
    def _fault(self, gib: MockGroupIBTI, how: str) -> None:
        gib.set_search_result(LOOKUP_IP, [hit("osi/public_leak", 4)])
        if how == "timeout":
            gib._collection_faults["osi/public_leak"] = [
                requests.exceptions.ReadTimeout("synthetic read timeout"),
                None,
                None,
            ]
        elif how == "tls":
            gib._collection_faults["osi/public_leak"] = [
                requests.exceptions.SSLError("certificate verify failed"),
                None,
                None,
            ]
        else:
            gib.fail_collection("osi/public_leak", int(how))

    @pytest.mark.parametrize(
        ("how", "reason"), [("429", "HTTP 429"), ("401", "HTTP 401"), ("timeout", "timeout"), ("tls", "TLS failure")]
    )
    def test_the_failed_pull_is_not_counted_and_its_row_says_not_searched(
        self, how, reason, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._fault(gib, how)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ON)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and asked(gib)[-1] == "osi/public_leak"
        item = entity(action_output)
        assert rows(item)["osi/public_leak"]["status"] == f"not searched: {reason}"
        text = insight(platform)
        assert text.startswith(
            f"Group-IB TI: IP {LOOKUP_IP} not found in 11 collections searched: ioc/primary, malware/cnc, hi/threat, "
            f"apt/threat, suspicious_ip/scanner, suspicious_ip/tor_node, suspicious_ip/open_proxy, "
            f"suspicious_ip/socks_proxy, suspicious_ip/vpn, hi/open_threats, attacks/deface."
        )  # the 11 of the list that answered
        assert f"Collections not searched: osi/public_leak ({reason})." in text and "synthetic" not in text

    def test_every_target_refused_and_the_extra_pull_failed_stays_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        for slug in IP_TARGETS:
            gib.fail_collection(slug, 404)
        self._fault(gib, "429")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ON)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "HTTP 429" in results.output_message
        assert (
            results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP]
            and results.json_output.json_result["entities"] == []
        )
        assert platform.insights == []


class TestARefusalThenASpentBudget:
    def test_it_is_the_time_budget_outcome_not_the_licence_message(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        gib.on_updated = clock.ticker(70)  # the first request spends the whole slice
        gib.fail_collection("ioc/primary", 404)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context=deadline_in(100))

        results = action_output.results
        assert asked(gib) == ["ioc/primary"]
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.json_output.json_result["summary"][
            "pending"
        ] == [LOOKUP_IP]
        assert "time budget" in results.output_message and "no collection on" not in results.output_message
        assert results.output_message != NOTHING_AVAILABLE and platform.insights == []


class TestTexts:
    def test_the_nothing_available_message_names_the_account_wide_block(self) -> None:
        assert enrichment.SEARCH_NOTHING_AVAILABLE == NOTHING_AVAILABLE

    def test_the_readme_quotes_the_message_with_the_block(self) -> None:
        readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
        assert (
            "name collections this account is granted in Collections - Ping lists them. Or a temporary account-wide "
            "block" in readme
        )

    def test_the_global_search_parameter_names_a_wrong_shaped_answer(self) -> None:
        definition = yaml.safe_load((ROOT / "actions" / "search_ti.yaml").read_text(encoding="utf-8"))
        text = next(p["description"] for p in definition["parameters"] if p["name"] == PARAM_GLOBAL_SEARCH)
        assert "an answer of the wrong shape" in text

    def test_the_docs_state_the_ddos_alone_rule(self) -> None:
        readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
        assert (
            "the only collection on the list" in readme
            and "not found in attacks/ddos (searched within your hunting rules)" in readme
        )
        from ..common import full_description

        assert "the only collection on the list" in full_description("Search TI")
