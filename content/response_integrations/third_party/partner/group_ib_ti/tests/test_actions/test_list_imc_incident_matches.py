"""List IMC Incident Matches: the match pointers of one incident per collection, DESC only,
reconciled against matchCounts; evidence `served` / `partial` / `unavailable`; the collection pull is the unit."""

from __future__ import annotations

import json

import pytest
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import list_imc_incident_matches
from group_ib_ti.core import imc
from group_ib_ti.core.imc import EVIDENCE_UNAVAILABLE_NOTE, LIST_KEYS

from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import (
    IMC_INCIDENT_IDS,
    IMC_MATCH_PAGE_TOKEN,
    IMC_POINTERS,
    imc_incident,
    imc_matches_page,
    uuid_of,
)
from .enrich_helpers import FakeClock, deadline_in, run

ID1, ID2 = (
    IMC_INCIDENT_IDS[1],
    IMC_INCIDENT_IDS[2],
)  # #1: compromisedAccount 2 + breachedDb 1; #2: vulnerability 5 (two pages)


def params(incident_id: str = ID1, **extra: str) -> dict:
    return {"Incident ID": incident_id, **extra}


def arm(gib: MockGroupIBTI, number: int = 1) -> None:
    gib.set_incident(imc_incident(number))
    gib.set_imc_matches(ID1, "compromised-accounts", [load_fixture("imc_matches_compromisedAccount_page1.json")])
    gib.set_imc_matches(ID1, "breached-db", [load_fixture("imc_matches_breachedDb_page1.json")])
    gib.set_imc_matches(
        ID2,
        "vulnerabilities",
        [
            load_fixture("imc_matches_vulnerability_page1.json"),
            load_fixture("imc_matches_vulnerability_last_page.json"),
        ],
    )


def match_requests(gib_session: GroupIBTISession) -> list[tuple[str, dict]]:
    return [
        (r.request.url.path.rsplit("/", 1)[-1], query_params(r.request))
        for r in gib_session.request_history
        if "/matches/" in r.request.url.path
    ]


def result(action_output: MockActionOutput) -> dict:
    return action_output.results.json_output.json_result


class TestList:
    def test_every_fired_collection_is_walked_desc_and_reconciled(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib)

        run(list_imc_incident_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        assert [segment for segment, _ in match_requests(gib_session)] == [
            "compromised-accounts",
            "breached-db",
        ]  # count order, zero counts skipped
        assert all(q["sortOrder"] == "SORT_ORDER_DESC" for _, q in match_requests(gib_session))
        out = result(action_output)
        assert set(out) == LIST_KEYS and out["id"] == ID1 and out["found"] is True
        by_key = {c["collection"]: c for c in out["collections"]}
        assert set(by_key) == {"compromisedAccount", "breachedDb"}
        account = by_key["compromisedAccount"]
        assert (
            account["reported"] == 2
            and account["listed"] == 2
            and account["complete"] is True
            and account["evidence"] == "served"
        )
        assert account["route"] == "compromised/account_group"
        assert [m["collection_item_id"] for m in account["matches"]] == IMC_POINTERS["compromisedAccount"]
        assert set(account["matches"][0]) == {"collection_item_id", "status", "matched_at"}
        assert out["summary"] == {"total_reported": 3, "total_listed": 3}
        assert (
            "idInIncident" not in json.dumps(out)
            and "nextPageToken" not in json.dumps(out)
            and "eyJ" not in json.dumps(out)
        )
        assert "3 of 3" in results.output_message

    def test_a_two_page_walk_follows_the_token_and_the_bound_cuts_it(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib, 2)

        run(list_imc_incident_matches, [], params(ID2))

        requests_ = match_requests(gib_session)
        assert (
            len(requests_) == 2
            and requests_[1][1]["pageToken"] == IMC_MATCH_PAGE_TOKEN
            and "pageToken" not in requests_[0][1]
        )
        (vulnerability,) = result(action_output)["collections"]
        assert (
            vulnerability["listed"] == 5 and vulnerability["complete"] is True and vulnerability["evidence"] == "served"
        )

    def test_max_matches_per_collection_bounds_the_walk_as_partial(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib, 2)

        run(list_imc_incident_matches, [], params(ID2, **{"Max matches per collection": "3"}))

        assert len(match_requests(gib_session)) == 1
        (vulnerability,) = result(action_output)["collections"]
        assert (
            vulnerability["listed"] == 3
            and vulnerability["reported"] == 5
            and vulnerability["evidence"] == "partial"
            and vulnerability["complete"] is False
        )
        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED

    def test_collections_narrows_the_walk_and_a_zero_count_key_is_named(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib)

        run(list_imc_incident_matches, [], params(Collections="compromisedAccount, gitLeak"))

        assert [segment for segment, _ in match_requests(gib_session)] == ["compromised-accounts"]
        out = result(action_output)
        assert [c["collection"] for c in out["collections"]] == ["compromisedAccount"]
        assert "gitLeak: no matches reported for this incident" in out["notes"]

    @pytest.mark.parametrize("value", ["telegram", "bogus", "compromised/account_group"])
    def test_an_unknown_collection_key_is_a_bad_parameter_before_any_request(
        self, value: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(list_imc_incident_matches, [], params(Collections=value))
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_FAILED
            and "Collections" in action_output.results.output_message
        )
        assert gib_session.request_history == [] and "Traceback" not in action_output.results.output_message

    def test_the_evidence_cutoff_is_unavailable_with_a_warning_not_a_failure(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_incident(imc_incident(1))  # the walks default to {"matches": []} against counts 2 and 1

        with caplog.at_level("WARNING"):
            run(list_imc_incident_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        out = result(action_output)
        assert all(
            c["evidence"] == "unavailable" and c["listed"] == 0 and c["complete"] is False for c in out["collections"]
        )
        assert EVIDENCE_UNAVAILABLE_NOTE in out["notes"][0] and "2026-0" not in EVIDENCE_UNAVAILABLE_NOTE
        assert "evidence unavailable" in caplog.text.lower() and "unavailable" in results.output_message

    def test_a_drained_walk_that_disagrees_with_the_count_is_incomplete_with_a_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_incident(imc_incident(1))
        gib.set_imc_matches(
            ID1,
            "compromised-accounts",
            [imc_matches_page("compromisedAccount", IMC_POINTERS["compromisedAccount"][:1])],
        )  # 1 of 2
        gib.set_imc_matches(ID1, "breached-db", [load_fixture("imc_matches_breachedDb_page1.json")])

        run(list_imc_incident_matches, [], params())

        account = next(c for c in result(action_output)["collections"] if c["collection"] == "compromisedAccount")
        assert (
            account["listed"] == 1
            and account["reported"] == 2
            and account["complete"] is False
            and account["evidence"] == "served"
        )
        assert any("compromisedAccount" in n and "1 of 2" in n for n in result(action_output)["notes"])

    def test_a_renamed_matches_key_is_a_failure_not_unavailable(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail("imc_matches", 200, {"items": []})

        run(list_imc_incident_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "'matches' list" in results.output_message
        assert "unavailable" not in results.output_message

    def test_a_5xx_on_one_collection_is_that_collections_note_and_the_others_continue(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail(
            "imc_matches", 503, "<html>bad gateway</html>", times=1
        )  # compromised-accounts fails, breached-db answers

        run(list_imc_incident_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        out = result(action_output)
        account = next(c for c in out["collections"] if c["collection"] == "compromisedAccount")
        assert (
            account["listed"] == 0
            and account["evidence"] == "not listed"
            and "did not answer (HTTP 503" in account["note"]
        )
        assert next(c for c in out["collections"] if c["collection"] == "breachedDb")["listed"] == 1
        assert "bad gateway" not in json.dumps(out) and "bad gateway" not in results.output_message

    def test_a_5xx_on_a_later_page_keeps_the_pages_read_as_a_partial_row(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The page-1 pointers stayed in `matches` while the row said "not listed" with
        # listed 0 and the summary left them out - a playbook read pointers off a row that claimed to have none.
        arm(gib, 2)
        page1 = len(load_fixture("imc_matches_vulnerability_page1.json")["matches"])
        gib.fail("imc_matches", 503, "<html>bad gateway</html>", after=1, times=1)  # page 1 answers, page 2 fails

        run(list_imc_incident_matches, [], params(ID2))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        out = result(action_output)
        (vulnerability,) = out["collections"]
        assert vulnerability["evidence"] == "partial" and vulnerability["complete"] is False
        assert (
            vulnerability["listed"] == page1 == len(vulnerability["matches"])
            and out["summary"]["total_listed"] == page1
        )
        assert "HTTP 503" in vulnerability["note"] and "bad gateway" not in json.dumps(out)

    @pytest.mark.parametrize(
        "incident_patch",
        [
            {"matchCounts": None, "matchTotals": {"total": 3}},
            {"matchCounts": {"total": 3}},
            {"matchCounts": {"total": 3, "byCollection": {"compromisedAccount": 0}}},
            # Re-spelled keys passed the earlier rule and still read as "no matches".
            {"matchCounts": {"total": 3, "byCollection": {"COLLECTION_COMPROMISED_ACCOUNT": 3}}},
            {"matchCounts": {"total": 3, "byCollection": {"compromised-accounts": 3}}},
            {"matchCounts": {}},
            {"matchCounts": {"sum": 3, "perCollection": {"compromisedAccount": 3}}},
            {"matchCounts": {"total": 3, "byCollection": [{"compromisedAccount": 3}]}},
        ],
        ids=[
            "matchCounts-renamed",
            "byCollection-missing",
            "no-non-zero-count",
            "enum-spelling",
            "path-segment-spelling",
            "empty-matchCounts",
            "total-and-byCollection-renamed",
            "byCollection-a-list",
        ],
    )
    def test_an_incident_whose_counts_moved_is_a_wrong_shape_not_zero_matches(
        self, incident_patch: dict, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # "Listed 0 of 0 ... across 0 collection(s)" with result true on a renamed
        # key.
        incident = {**imc_incident(1), **incident_patch}
        if incident.get("matchCounts") is None:
            incident.pop("matchCounts")
        gib.set_incident(incident)

        run(list_imc_incident_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False, (
            results.output_message
        )
        assert "matchCounts" in results.output_message and "Listed 0 of 0" not in results.output_message
        assert match_requests(gib_session) == []

    def test_an_honest_zero_count_incident_is_not_a_wrong_shape(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # The counts rule requires `total` and a `byCollection` object - an incident whose counts
        # are present and all zero is an answer ("no matches"), never a failure.
        from ciaops.collections_meta.imc import IMCCollections

        incident = {
            **imc_incident(1),
            "matchCounts": {"total": 0, "byCollection": {key: 0 for key in IMCCollections.ALL_COLLECTIONS}},
        }
        gib.set_incident(incident)

        run(list_imc_incident_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert match_requests(gib_session) == []

    def test_a_5xx_on_every_collection_ends_failed(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        arm(gib)
        gib.fail("imc_matches", 503, "<html>bad gateway</html>")
        run(list_imc_incident_matches, [], params())
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "did not answer (HTTP 503" in results.output_message
        )

    @pytest.mark.parametrize("status", [401, 403, 429])
    def test_run_level_faults_on_a_walk_end_failed(
        self, status: int, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail("imc_matches", status, {"code": 1, "message": "nope"})
        run(list_imc_incident_matches, [], params())
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and f"HTTP {status}" in results.output_message
            and "nope" not in results.output_message
        )

    def test_an_unknown_incident_is_not_found_after_the_probe(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        run(list_imc_incident_matches, [], params(uuid_of("nope")))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert [r.request.url.path.rsplit("/", 1)[-1] for r in gib_session.request_history] == [
            uuid_of("nope"),
            "updated",
        ]
        assert result(action_output)["found"] is False and result(action_output)["collections"] == []

    def test_a_spent_slice_leaves_the_remaining_collections_partial(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        arm(gib)
        clock = FakeClock()
        monkeypatch.setattr(imc, "_clock", clock)
        gib.on_imc = clock.ticker(500)  # every IMC request burns more than the whole budget

        run(list_imc_incident_matches, [], params(), input_context=deadline_in(600))

        assert [segment for segment, _ in match_requests(gib_session)] == ["compromised-accounts"]
        out = result(action_output)
        assert any("breachedDb" in n and "time budget" in n for n in out["notes"])
        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED

    def test_never_asc(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib, 2)
        run(list_imc_incident_matches, [], params(ID2))
        assert all(
            q.get("sortOrder") == "SORT_ORDER_DESC"
            for r in gib_session.request_history
            for q in [query_params(r.request)]
            if "/matches/" in r.request.url.path
        )
        assert "SORT_ORDER_ASC" not in json.dumps([query_params(r.request) for r in gib_session.request_history])
