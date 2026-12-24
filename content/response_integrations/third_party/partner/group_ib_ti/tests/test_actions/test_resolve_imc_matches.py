"""Resolve IMC Matches: the TI records behind up to N match
pointers, one paced request each, masked with the TI route's own rules; the lookup is the unit, the run goes on."""

from __future__ import annotations

import hashlib
import json

import pytest
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import resolve_imc_matches
from group_ib_ti.core import imc
from group_ib_ti.core.imc import BREACHED_BUDGET_NOTE, BREACHED_FAILED_NOTE, EVIDENCE_UNAVAILABLE_NOTE, RESOLVE_KEYS
from group_ib_ti.core.masking import SECRET_PLACEHOLDER

from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import (
    IMC_INCIDENT_IDS,
    IMC_POINTERS,
    account_group,
    breached,
    forums,
    imc_incident,
    imc_matches_page,
    threat_report,
)
from ..test_resilience.test_error_matrix import FAULTS as MATRIX_FAULTS
from .enrich_helpers import FakeClock, deadline_in, run

ID1, ID3 = IMC_INCIDENT_IDS[1], IMC_INCIDENT_IDS[3]  # #1: compromisedAccount 2 + breachedDb 1; #3: darkWeb 1 + threat 1
ACC1, ACC2 = IMC_POINTERS["compromisedAccount"]
BREACH = IMC_POINTERS["breachedDb"][0]


def params(incident_id: str = ID1, **extra: str) -> dict:
    return {"Incident ID": incident_id, **extra}


def arm(gib: MockGroupIBTI) -> None:
    gib.set_incident(imc_incident(1))
    gib.set_imc_matches(ID1, "compromised-accounts", [load_fixture("imc_matches_compromisedAccount_page1.json")])
    gib.set_imc_matches(ID1, "breached-db", [load_fixture("imc_matches_breachedDb_page1.json")])
    gib.set_record("compromised/account_group", ACC1, account_group(1))
    gib.set_record("compromised/account_group", ACC2, account_group(2))
    gib.set_record("compromised/breached", BREACH, breached(1))


def arm_two_routes(gib: MockGroupIBTI) -> None:
    gib.set_incident(imc_incident(3))
    gib.set_imc_matches(ID3, "dark-web", [load_fixture("imc_matches_darkWeb_page1.json")])
    gib.set_imc_matches(ID3, "threats", [load_fixture("imc_matches_threat_page1.json")])
    gib.set_record("darkweb/forums", IMC_POINTERS["darkWeb"][0], forums(1))
    gib.set_record("hi/threat", IMC_POINTERS["threat"][0], threat_report("hi/threat"))


def by_id_paths(gib_session: GroupIBTISession) -> list[str]:
    return [
        r.request.url.path[len("/api/v2/") :]
        for r in gib_session.request_history
        if "/imc/" not in r.request.url.path and "granted" not in r.request.url.path
    ]


def result(action_output: MockActionOutput) -> dict:
    return action_output.results.json_output.json_result


def by_pointer(action_output: MockActionOutput) -> dict[str, dict]:
    return {r["collection_item_id"]: r for r in result(action_output)["resolved"]}


class TestResolve:
    def test_the_default_cap_resolves_every_pointer_masked_and_reports_the_cap(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        arm(gib)

        with caplog.at_level("DEBUG"):
            run(resolve_imc_matches, [], params(**{"Mask sensitive data": "true"}))  # Masking is opt-in

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        assert by_id_paths(gib_session) == [
            f"compromised/account_group/{ACC1}",
            f"compromised/account_group/{ACC2}",
            f"compromised/breached/{BREACH}",
        ]
        out = result(action_output)
        assert set(out) == RESOLVE_KEYS and out["id"] == ID1 and out["found"] is True
        assert out["summary"] == {
            "requested": 3,
            "resolved": 3,
            "gone": 0,
            "failed": 0,
            "skipped": 0,
            "cap": 10,
            "cap_reached": False,
        }
        rows = by_pointer(action_output)
        assert set(rows[ACC1]) == {"collection", "route", "collection_item_id", "status", "record", "note"}
        assert (
            rows[ACC1]["status"] == "resolved"
            and rows[ACC1]["route"] == "compromised/account_group"
            and rows[ACC1]["collection"] == "compromisedAccount"
        )
        assert rows[ACC1]["record"]["password"] == SECRET_PLACEHOLDER and rows[ACC1]["record"]["events"][0][
            "additionalData"
        ]["raw"].startswith("[masked raw, ")
        assert rows[BREACH]["record"]["password"] == [SECRET_PLACEHOLDER] and rows[BREACH]["record"]["addInfo"] == [
            SECRET_PLACEHOLDER
        ]
        text = json.dumps(out)
        for planted in ("Synthetic-Pass-1!", "Synthetic-Pass-2!", "Synthetic-Pass-B1!", "Synthetic PII blob"):
            assert planted not in text and planted not in caplog.text, planted
        assert "idInIncident" not in text and "nextPageToken" not in text
        assert "Resolved 3 of 3 match(es), cap 10" in results.output_message

    def test_the_cap_is_honoured_and_reported(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib)

        run(resolve_imc_matches, [], params(**{"Max records": "1"}))

        assert by_id_paths(gib_session) == [f"compromised/account_group/{ACC1}"]
        out = result(action_output)
        assert out["summary"]["cap"] == 1 and out["summary"]["cap_reached"] is True and out["summary"]["resolved"] == 1
        assert "cap 1" in action_output.results.output_message and action_output.results.result_value is True

    def test_one_limiter_paces_every_request_of_the_action(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        arm(gib)
        clock = FakeClock()
        slept: list[float] = []

        def sleep(seconds: float) -> None:
            slept.append(seconds)
            clock.now += seconds

        monkeypatch.setattr(imc, "_clock", clock)
        monkeypatch.setattr(imc, "_sleep", sleep)

        run(resolve_imc_matches, [], params())

        requests_made = len(gib_session.request_history)
        assert requests_made == 6  # incident, two match pages, three lookups
        assert len(slept) == requests_made - 1 and all(abs(s - 1.5) < 1e-9 for s in slept)

    def test_a_record_whose_id_differs_from_the_pointer_is_not_attributed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.set_record("compromised/account_group", ACC2, {**account_group(2), "id": "another-id"})

        run(resolve_imc_matches, [], params())

        row = by_pointer(action_output)[ACC2]
        assert (
            row["status"] == "failed" and row["record"] is None and row["note"] == "record id differs from the pointer"
        )
        assert result(action_output)["summary"]["failed"] == 1 and result(action_output)["summary"]["resolved"] == 2

    def test_the_breached_join_is_on_the_first_element_of_the_id_list(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        run(resolve_imc_matches, [], params())
        assert by_pointer(action_output)[BREACH]["status"] == "resolved" and by_pointer(action_output)[BREACH][
            "record"
        ]["id"] == [BREACH]

    def test_a_404_marks_the_pointer_gone_after_one_grant_probe_per_route(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib)
        gib.records.pop(("compromised/account_group", ACC1))
        gib.records.pop(("compromised/account_group", ACC2))

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        assert (
            rows[ACC1]["status"] == "gone"
            and rows[ACC1]["note"] == "no longer available in compromised/account_group"
            and rows[ACC2]["status"] == "gone"
        )
        assert [r.request.url.path for r in gib_session.request_history].count("/api/v2/user/granted_collections") == 1
        assert (
            result(action_output)["summary"]["gone"] == 2
            and action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        )

    def test_a_404_on_a_route_the_account_is_not_granted_is_skipped_not_gone(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.records.pop(("compromised/account_group", ACC1))
        gib.granted_collections = [
            g for g in gib.granted_collections if g.get("collection") != "compromised/account_group"
        ]

        run(resolve_imc_matches, [], params())

        row = by_pointer(action_output)[ACC1]
        assert (
            row["status"] == "skipped"
            and "compromised/account_group is not granted" in row["note"]
            and "Ping" in row["note"]
        )

    @pytest.mark.parametrize("fault", ["503", "drop"])
    def test_a_grant_probe_that_does_not_answer_marks_the_pointer_gone_unverified(
        self, fault: str, action_output: MockActionOutput, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        # The probe after a first 404 was unguarded - a 5xx or a dropped connection on
        # user/granted_collections escaped the action with a traceback and lost the records already resolved.
        arm(gib)
        gib.records.pop(("compromised/account_group", ACC2))  # ACC1 resolves, ACC2 answers 404 -> the probe
        if fault == "503":
            gib.fail("granted_collections", 503, "<html>bad gateway</html>")
        else:
            gib.drop_connection("granted_collections", times=10)

        with caplog.at_level("DEBUG"):
            run(resolve_imc_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        rows = by_pointer(action_output)
        assert rows[ACC1]["status"] == "resolved"
        assert rows[ACC2]["status"] == "gone" and rows[ACC2]["note"] == imc.GRANT_UNVERIFIED_NOTE.format(
            "compromised/account_group"
        )
        assert (
            "Traceback" not in caplog.text
            and "bad gateway" not in caplog.text
            and "bad gateway" not in json.dumps(result(action_output))
        )

    @pytest.mark.parametrize(("status", "phrase"), [(429, "HTTP 429"), (401, "rejected the credentials")])
    def test_a_grant_probe_refused_for_the_account_is_run_level_with_the_records_so_far_kept(
        self,
        status: int,
        phrase: str,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        arm(gib)
        gib.records.pop(("compromised/account_group", ACC2))
        gib.fail("granted_collections", status, {"code": 1, "message": "synthetic"})

        with caplog.at_level("DEBUG"):
            run(resolve_imc_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and phrase in results.output_message, (
            results.output_message
        )
        assert (
            by_pointer(action_output)[ACC1]["status"] == "resolved"
        )  # the result JSON is written, the earlier record kept
        assert "Traceback" not in caplog.text

    @pytest.mark.parametrize("fault", MATRIX_FAULTS, ids=[f[0] for f in MATRIX_FAULTS])
    def test_the_grant_probe_against_every_matrix_fault(
        self, fault, action_output: MockActionOutput, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        # The probe step's own error-matrix row (it cannot sit in the shared matrix: its 5xx is tolerated - the pointer
        # is
        # gone with the grant unverified - while Ping's 5xx on the same route must fail).
        label, status, body, phrase, _ = fault
        arm(gib)
        gib.records.pop(("compromised/account_group", ACC2))
        gib.fail("granted_collections", status, body)

        with caplog.at_level("DEBUG"):
            run(resolve_imc_matches, [], params())

        results = action_output.results
        assert by_pointer(action_output)[ACC1]["status"] == "resolved"  # the result JSON is always written
        # (ciaops itself logs a preview of a non-JSON body at ERROR, so the penguin is asserted absent from run history
        # only.)
        assert "Traceback" not in caplog.text and "o_o" not in results.output_message
        if label == "list body":  # an empty grant list is a documented answer: the route is not granted
            assert results.execution_state.value == EXECUTION_STATE_COMPLETED
            assert (
                by_pointer(action_output)[ACC2]["status"] == "skipped"
                and "not granted" in by_pointer(action_output)[ACC2]["note"]
            )
        elif label == "503":
            assert results.execution_state.value == EXECUTION_STATE_COMPLETED
            assert by_pointer(action_output)[ACC2]["note"] == imc.GRANT_UNVERIFIED_NOTE.format(
                "compromised/account_group"
            )
        else:
            assert results.execution_state.value == EXECUTION_STATE_FAILED, (label, results.output_message)
            assert phrase in results.output_message or "user/granted_collections" in results.output_message, (
                label,
                results.output_message,
            )

    def test_no_grant_probe_starts_once_the_budget_is_spent(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        arm(gib)
        gib.records.pop(("compromised/account_group", ACC2))
        # The budget is checked before each lookup (ACC1, ACC2) and before the probe; it is spent by the time ACC2's 404
        # would be followed by the probe.
        left = iter([200.0, 200.0, 0.0])
        monkeypatch.setattr(imc, "_budget_left", lambda deadline: next(left, 0.0) if deadline is not None else None)
        monkeypatch.setattr(imc, "action_budget", lambda siemplify: float("inf"))  # the walks run; _budget_left decides

        run(resolve_imc_matches, [], params())

        assert [r.request.url.path for r in gib_session.request_history].count("/api/v2/user/granted_collections") == 0
        row = by_pointer(action_output)[ACC2]
        assert row["status"] == "gone" and row["note"] == imc.GRANT_UNVERIFIED_NOTE.format("compromised/account_group")
        assert by_pointer(action_output)[ACC1]["status"] == "resolved"

    def test_a_breached_404_is_gone_and_never_blamed_on_the_grant(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # Compromised/breached is not on the grant list while its by-id route still serves records - the probe would
        # always read it as "not granted".
        arm(gib)
        gib.records.pop(("compromised/breached", BREACH))
        assert not any(g.get("collection") == "compromised/breached" for g in gib.granted_collections)

        run(resolve_imc_matches, [], params())

        row = by_pointer(action_output)[BREACH]
        assert row["status"] == "gone" and row["note"] == "no longer available in compromised/breached"
        assert "not granted" not in json.dumps(result(action_output)) and "Ping" not in (row["note"] or "")
        assert [r.request.url.path for r in gib_session.request_history].count("/api/v2/user/granted_collections") == 0

    @pytest.mark.parametrize(
        "incident_patch",
        [
            {"matchCounts": None, "matchTotals": {"total": 3}},  # renamed
            {"matchCounts": {"total": 3}},  # byCollection missing while total > 0
            {
                "matchCounts": {"total": 3, "byCollection": {"compromisedAccount": 0}}
            },  # total > 0 and no per-collection count
            # Re-spelled keys passed an earlier rule and still read as "no matches".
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
    def test_an_incident_whose_counts_moved_is_a_wrong_shape_not_no_matches(
        self, incident_patch: dict, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # A renamed matchCounts / byCollection read as "No matches reported" on a
        # green run.
        incident = {**imc_incident(1), **incident_patch}
        if incident.get("matchCounts") is None:
            incident.pop("matchCounts")
        gib.set_incident(incident)

        run(resolve_imc_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False, (
            results.output_message
        )
        assert "matchCounts" in results.output_message and "No matches reported" not in results.output_message
        assert by_id_paths(gib_session) == []

    def test_a_403_on_one_route_fails_that_match_and_the_others_continue(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm_two_routes(gib)
        gib.fail(
            "by_id", 403, {"code": 1, "message": "Forbidden"}, times=1
        )  # darkWeb (first by count order) is refused, threat answers

        run(resolve_imc_matches, [], params(ID3))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        rows = by_pointer(action_output)
        # The grant list names darkweb/forums, so the 403 is not a missing grant.
        assert (
            rows[IMC_POINTERS["darkWeb"][0]]["status"] == "failed"
            and "not granted" not in rows[IMC_POINTERS["darkWeb"][0]]["note"]
        )
        assert (
            rows[IMC_POINTERS["threat"][0]]["status"] == "resolved"
            and rows[IMC_POINTERS["threat"][0]]["record"]["title"] == "Synthetic cybercrime campaign report"
        )
        assert "rejected the credentials" not in results.output_message

    def test_a_401_on_a_route_is_the_credentials_and_ends_failed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail("by_id", 401, {"code": 1, "message": "Unauthorized"})
        run(resolve_imc_matches, [], params())
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_FAILED
            and "rejected the credentials" in action_output.results.output_message
        )

    def test_a_5xx_on_a_fast_route_is_that_lookups_failure_and_the_run_goes_on(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail("by_id", 503, "<html>bad gateway</html>", times=1)

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        assert (
            rows[ACC1]["status"] == "failed" and "HTTP 503" in rows[ACC1]["note"] and rows[ACC2]["status"] == "resolved"
        )
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and "bad gateway" not in json.dumps(result(action_output))
        )

    def test_a_429_is_run_level_with_the_records_so_far_kept(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail("by_id", 429, {"code": 8, "message": "rate limit exceeded"}, after=1)

        run(resolve_imc_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "HTTP 429" in results.output_message
        assert by_pointer(action_output)[ACC1]["status"] == "resolved"

    def test_a_breached_failure_is_one_attempt_and_never_fails_the_action(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        arm(gib)
        gib.drop_connection("by_id", after=2)  # the third lookup is compromised/breached
        # The mock session replaces requests.Session, so urllib3's retries never run here: "one attempt" is proven by
        # the
        # breached lookup going through the retries-off poller (its adapter is pinned in tests/test_core/test_imc.py).
        built: list = []
        real_build = imc.build_imc_poller

        def spy(*args, **kwargs):
            poller = real_build(*args, **kwargs)
            built.append(poller)
            return poller

        monkeypatch.setattr(imc, "build_imc_poller", spy)
        looked_up_by: list = []
        real_resolve = imc._resolve_one

        def resolve_spy(poller, collection, route, pointer, state, limiter):
            looked_up_by.append((route, poller.retries))
            return real_resolve(poller, collection, route, pointer, state, limiter)

        monkeypatch.setattr(imc, "_resolve_one", resolve_spy)

        run(resolve_imc_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert (
            gib.calls("by_id") == 3
        )  # two account_group lookups and one breached attempt (a raised call has no history)
        assert ("compromised/breached", 0) in looked_up_by and [r for r, _ in looked_up_by].count(
            "compromised/breached"
        ) == 1
        assert all(retries is None for route, retries in looked_up_by if route != "compromised/breached")
        row = by_pointer(action_output)[BREACH]
        assert row["status"] == "failed" and row["note"] == BREACHED_FAILED_NOTE
        assert result(action_output)["summary"]["resolved"] == 2

    def test_breached_is_attempted_at_most_once_per_run_unless_named_alone(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_incident({
            **imc_incident(1),
            "matchCounts": {
                "total": 2,
                "byCollection": {
                    **imc_incident(1)["matchCounts"]["byCollection"],
                    "compromisedAccount": 0,
                    "breachedDb": 2,
                },
            },
        })
        gib.set_imc_matches(ID1, "breached-db", [imc_matches_page("breachedDb", [BREACH, "b" * 32])])
        gib.set_record("compromised/breached", BREACH, breached(1))
        gib.set_record("compromised/breached", "b" * 32, {**breached(2), "id": ["b" * 32]})

        run(resolve_imc_matches, [], params())
        assert by_id_paths(gib_session) == [f"compromised/breached/{BREACH}"]
        rows = by_pointer(action_output)
        assert rows["b" * 32]["status"] == "skipped" and "at most once" in rows["b" * 32]["note"]

        gib_session.request_history.clear()
        gib.set_imc_matches(
            ID1, "breached-db", [imc_matches_page("breachedDb", [BREACH, "b" * 32])]
        )  # the mock serves each page once
        run(resolve_imc_matches, [], params(Collections="breachedDb"))
        assert len(by_id_paths(gib_session)) == 2

    def test_breached_is_not_attempted_with_less_than_130_seconds_of_budget(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        arm(gib)
        monkeypatch.setattr(imc, "_clock", FakeClock())

        run(resolve_imc_matches, [], params(), input_context=deadline_in(150))  # 60 % of 150 s = 90 s < 130 s

        assert f"compromised/breached/{BREACH}" not in by_id_paths(gib_session)
        row = by_pointer(action_output)[BREACH]
        assert row["status"] == "skipped" and row["note"] == BREACHED_BUDGET_NOTE and "130" in BREACHED_BUDGET_NOTE
        assert (
            result(action_output)["summary"]["resolved"] == 2
            and action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        )

    # An incident whose only evidence is breachedDb - a route that answers 200 only some of the time - ended FAILED
    # ("Nothing resolved"); a breached failure never fails the action.
    BREACHED_ONLY = "the compromised/breached lookups failed or were not attempted"

    @staticmethod
    def _arm_breached_only(gib: MockGroupIBTI) -> None:
        gib.set_incident({
            **imc_incident(1),
            "matchCounts": {
                "total": 2,
                "byCollection": {
                    **imc_incident(1)["matchCounts"]["byCollection"],
                    "compromisedAccount": 0,
                    "breachedDb": 2,
                },
            },
        })
        gib.set_imc_matches(ID1, "breached-db", [imc_matches_page("breachedDb", [BREACH, "b" * 32])])
        gib.set_record("compromised/breached", BREACH, breached(1))
        gib.set_record("compromised/breached", "b" * 32, {**breached(2), "id": ["b" * 32]})

    @pytest.mark.parametrize("fault", ["500", "drop"])
    def test_a_breached_only_incident_whose_lookup_fails_ends_completed_not_failed(
        self, fault: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        self._arm_breached_only(gib)
        if fault == "500":
            gib.fail("by_id", 500, times=1)
        else:
            gib.drop_connection("by_id")

        run(resolve_imc_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False, (
            results.output_message
        )
        assert self.BREACHED_ONLY in results.output_message and "re-run later" in results.output_message
        assert "Nothing resolved" not in results.output_message
        rows = by_pointer(action_output)
        assert rows[BREACH]["status"] == "failed" and rows[BREACH]["note"] == BREACHED_FAILED_NOTE
        assert rows["b" * 32]["status"] == "skipped" and "at most once" in rows["b" * 32]["note"]

    def test_a_breached_only_incident_without_budget_ends_completed_not_failed(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        self._arm_breached_only(gib)
        monkeypatch.setattr(imc, "_clock", FakeClock())

        run(resolve_imc_matches, [], params(), input_context=deadline_in(150))  # 90 s of budget < 130 s

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False, (
            results.output_message
        )
        assert self.BREACHED_ONLY in results.output_message
        assert by_id_paths(gib_session) == []
        assert {r["note"] for r in result(action_output)["resolved"]} == {BREACHED_BUDGET_NOTE}

    def test_a_breached_failure_beside_a_real_failure_still_ends_failed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The narrow branch must not swallow a non-breached failure: every lookup answers 500 here.
        arm(gib)
        gib.fail("by_id", 500)

        run(resolve_imc_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False, (
            results.output_message
        )
        assert "Nothing resolved" in results.output_message and self.BREACHED_ONLY not in results.output_message
        rows = by_pointer(action_output)
        assert rows[ACC1]["status"] == "failed" and rows[BREACH]["note"] == BREACHED_FAILED_NOTE

    def test_a_malformed_pointer_is_skipped_before_any_request(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_incident(imc_incident(1))
        page = imc_matches_page("compromisedAccount", [ACC1, ".."])
        page["matches"].append({
            "matchInfo": {
                "idInIncident": "x",
                "collectionItemId": "",
                "status": "RULE_MATCH_STATUS_NEW",
                "matchedAt": "2026-01-10T06:00:00Z",
            }
        })
        gib.set_imc_matches(ID1, "compromised-accounts", [page])
        gib.set_imc_matches(ID1, "breached-db", [load_fixture("imc_matches_breachedDb_page1.json")])
        gib.set_record("compromised/account_group", ACC1, account_group(1))
        gib.set_record("compromised/breached", BREACH, breached(1))

        run(resolve_imc_matches, [], params())

        assert by_id_paths(gib_session) == [f"compromised/account_group/{ACC1}", f"compromised/breached/{BREACH}"]
        rows = result(action_output)["resolved"]
        skipped = [r for r in rows if r["status"] == "skipped"]
        assert len(skipped) == 2 and all("pointer" in r["note"] for r in skipped)
        assert result(action_output)["summary"] == {
            "requested": 4,
            "resolved": 2,
            "gone": 0,
            "failed": 0,
            "skipped": 2,
            "cap": 10,
            "cap_reached": False,
        }

    def test_the_evidence_cutoff_gives_result_false_with_the_unavailable_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_incident(imc_incident(1))  # every walk answers {"matches": []} against non-zero counts

        run(resolve_imc_matches, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        out = result(action_output)
        assert (
            out["resolved"] == []
            and out["summary"]["requested"] == 0
            and any(EVIDENCE_UNAVAILABLE_NOTE in n for n in out["notes"])
        )
        assert "0 of 0" not in results.output_message and "unavailable" in results.output_message

    def test_a_zero_count_collections_key_is_named(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        arm(gib)
        run(resolve_imc_matches, [], params(Collections="compromisedAccount, publicLeak"))
        assert "publicLeak: no matches reported for this incident" in result(action_output)["notes"]
        assert result(action_output)["summary"]["requested"] == 2

    def test_a_wrong_shape_record_is_that_lookups_failure(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.set_record("compromised/account_group", ACC1, {"items": []})
        run(resolve_imc_matches, [], params())
        row = by_pointer(action_output)[ACC1]
        assert (
            row["status"] == "failed" and "instead of an object with an 'id'" in row["note"] and row["record"] is None
        )

    def test_everything_skipped_or_failed_ends_failed_with_the_classes(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"})
        run(resolve_imc_matches, [], params())
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "HTTP 403 although" in results.output_message
            and "Forbidden" not in results.output_message
        )

    def test_the_result_is_size_guarded(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        arm(gib)
        gib.set_record(
            "compromised/account_group",
            ACC1,
            {**account_group(1), **{f"description{k}": "x" * 50_000 for k in range(20)}},
        )  # One string is capped at 65,536 chars, so the bulk is many strings under the cap

        run(resolve_imc_matches, [], params(), input_context={"max_json_result_size": 1})

        out = result(action_output)
        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert (
            any("omitted" in n for n in out["notes"])
            and by_pointer(action_output)[ACC1]["record"] is None
            and by_pointer(action_output)[ACC1]["status"] == "resolved"
        )

    def test_never_asc_and_no_cursor_in_the_result(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib)
        run(resolve_imc_matches, [], params())
        assert "SORT_ORDER_ASC" not in json.dumps([query_params(r.request) for r in gib_session.request_history])
        assert "nextPageToken" not in json.dumps(result(action_output)) and "idInIncident" not in json.dumps(
            result(action_output)
        )

    def test_an_unknown_incident_is_not_found_after_the_probe(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        run(resolve_imc_matches, [], params(IMC_INCIDENT_IDS[2]))
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.result_value is False
            and result(action_output)["found"] is False
        )


def _grant_reads(gib_session: GroupIBTISession) -> int:
    return [r.request.url.path for r in gib_session.request_history].count("/api/v2/user/granted_collections")


def _arm_accounts(gib: MockGroupIBTI, count: int) -> list[str]:
    """Incident #1 with ``count`` compromisedAccount pointers (and no breachedDb one), each with a record to read."""
    import copy

    incident = copy.deepcopy(imc_incident(1))
    pointers = [hashlib.sha1(f"forbidden-run-{n}".encode()).hexdigest() for n in range(count)]  # noqa: S324 - an id
    counts = incident["matchCounts"]["byCollection"]
    accounts = next(key for key, value in counts.items() if value == 2)  # incident #1: two account pointers
    incident["matchCounts"] = {"total": count, "byCollection": {key: count if key == accounts else 0 for key in counts}}
    page = copy.deepcopy(load_fixture("imc_matches_compromisedAccount_page1.json"))
    template = page["matches"][0]
    page["matches"] = [
        {"matchInfo": {**template["matchInfo"], "collectionItemId": pointer, "idInIncident": f"id-{n}"}}
        for n, pointer in enumerate(pointers)
    ]
    gib.set_incident(incident)
    gib.set_imc_matches(ID1, "compromised-accounts", [page])
    for n, pointer in enumerate(pointers):
        gib.set_record("compromised/account_group", pointer, {**account_group(1), "id": pointer})
    return pointers


class TestARecordThatAnswers403:
    """One record of a collection can answer HTTP 403 while the collection is granted and its other records are
    read. A single 403 says nothing about the collection: the grant list does, and so do the other answers."""

    ROUTE = "compromised/account_group"

    def test_only_that_match_is_unavailable_and_the_others_are_resolved(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, times=1)  # the first pointer only

        run(resolve_imc_matches, [], params())

        results, rows = action_output.results, by_pointer(action_output)
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        assert rows[ACC1]["status"] == "gone" and rows[ACC1]["note"] == imc.RECORD_FORBIDDEN_NOTE.format(self.ROUTE)
        assert rows[ACC2]["status"] == "resolved" and rows[BREACH]["status"] == "resolved"
        assert "not granted" not in json.dumps(result(action_output)) and "not granted" not in results.output_message
        assert _grant_reads(gib_session) == 1
        assert result(action_output)["summary"] == {
            "requested": 3, "resolved": 2, "gone": 1, "failed": 0, "skipped": 0, "cap": 10, "cap_reached": False
        }  # fmt: skip

    def test_a_later_record_that_is_read_settles_an_earlier_403(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        pointers = _arm_accounts(gib, 4)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, times=2)  # the first two, then two are read

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        assert [rows[p]["status"] for p in pointers] == ["gone", "gone", "resolved", "resolved"]

    def test_a_collection_the_grant_list_does_not_name_is_not_granted_and_the_rest_is_skipped(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib)
        gib.granted_collections = [g for g in gib.granted_collections if g.get("collection") != self.ROUTE]
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, times=1)

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        assert rows[ACC1]["status"] == "skipped" and rows[ACC1]["note"] == imc.NOT_GRANTED_NOTE.format(self.ROUTE)
        assert rows[ACC2]["status"] == "skipped" and rows[ACC2]["note"] == imc.NOT_GRANTED_NOTE.format(self.ROUTE)
        assert by_id_paths(gib_session).count(f"{self.ROUTE}/{ACC2}") == 0  # not asked again
        assert rows[BREACH]["status"] == "resolved"

    def test_a_403_with_nothing_else_read_on_the_collection_is_a_failure_not_a_missing_grant(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm_two_routes(gib)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, times=1)  # darkWeb's only pointer

        run(resolve_imc_matches, [], params(ID3))

        results, rows = action_output.results, by_pointer(action_output)
        forum = rows[IMC_POINTERS["darkWeb"][0]]
        assert forum["status"] == "failed" and forum["note"] == imc.ROUTE_FORBIDDEN_NOTE.format("darkweb/forums")
        assert "not granted" not in forum["note"]
        assert rows[IMC_POINTERS["threat"][0]]["status"] == "resolved"
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED

    def test_every_record_refused_ends_failed_and_stops_asking_after_three(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        pointers = _arm_accounts(gib, 5)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"})

        run(resolve_imc_matches, [], params())

        results, rows = action_output.results, by_pointer(action_output)
        assert results.execution_state.value == EXECUTION_STATE_FAILED  # never "nothing found"
        assert [rows[p]["status"] for p in pointers] == ["failed", "failed", "failed", "skipped", "skipped"]
        assert rows[pointers[3]]["note"] == imc.ROUTE_DENIED_NOTE.format(self.ROUTE, imc.FORBIDDEN_STREAK_LIMIT)
        assert len(by_id_paths(gib_session)) == imc.FORBIDDEN_STREAK_LIMIT
        assert "HTTP 403 although" in results.output_message and "Forbidden" not in results.output_message
        assert "not granted" not in results.output_message

    def test_a_grant_list_that_cannot_be_read_leaves_the_match_failed_and_the_run_going(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, times=1)
        gib.fail("granted_collections", 503)

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        # ACC2 was read, so the collection serves records: the 403 was that record's.
        assert rows[ACC1]["status"] == "gone" and rows[ACC2]["status"] == "resolved"

    def test_a_404_with_the_grant_unverified_does_not_settle_a_403(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.records.pop((self.ROUTE, ACC1))  # ACC1: 404
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1)  # ACC2: 403
        gib.fail("granted_collections", 503)

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        assert rows[ACC1]["note"] == imc.GRANT_UNVERIFIED_NOTE.format(self.ROUTE)
        assert rows[ACC2]["status"] == "failed"
        assert rows[ACC2]["note"] == imc.ROUTE_FORBIDDEN_UNVERIFIED_NOTE.format(self.ROUTE)

    def test_a_server_error_on_the_collection_does_not_settle_a_403(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        pointers = _arm_accounts(gib, 2)
        gib.fail_sequence("by_id", [(403, {"code": 1, "message": "Forbidden"})])
        gib.fail("by_id", 503, after=1)

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        assert rows[pointers[0]]["status"] == "failed"
        assert rows[pointers[0]]["note"] == imc.ROUTE_FORBIDDEN_NOTE.format(self.ROUTE)
        assert rows[pointers[1]]["status"] == "failed" and "HTTP 503" in rows[pointers[1]]["note"]

    def test_a_record_with_another_id_counts_as_the_collection_answering(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        pointers = _arm_accounts(gib, 2)
        gib.set_record(self.ROUTE, pointers[1], {**account_group(1), "id": "0" * 40})
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, times=1)

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        assert rows[pointers[1]]["note"] == imc.ID_MISMATCH_NOTE
        assert rows[pointers[0]]["status"] == "gone"
        assert rows[pointers[0]]["note"] == imc.RECORD_FORBIDDEN_NOTE.format(self.ROUTE)

    def test_a_collection_that_served_a_record_is_asked_however_many_403s_follow(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        pointers = _arm_accounts(gib, 6)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, after=1)  # the first is read, five refused

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        assert [rows[p]["status"] for p in pointers] == ["resolved"] + ["gone"] * 5
        assert len(by_id_paths(gib_session)) == 6

    def test_a_run_that_stops_after_a_403_leaves_no_row_unsettled(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        pointers = _arm_accounts(gib, 3)
        gib.fail_sequence("by_id", [(403, {"code": 1, "message": "Forbidden"})])
        gib.fail("by_id", 401, after=1)

        run(resolve_imc_matches, [], params())

        results, out = action_output.results, result(action_output)
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        rows = by_pointer(action_output)
        assert rows[pointers[0]]["status"] == "failed"
        assert rows[pointers[0]]["note"] == imc.ROUTE_FORBIDDEN_NOTE.format(self.ROUTE)
        assert {row["status"] for row in out["resolved"]} <= {"resolved", "gone", "failed", "skipped"}
        assert set(out["summary"]) == {"requested", "resolved", "gone", "failed", "skipped", "cap", "cap_reached"}

    def test_an_incident_whose_only_evidence_is_a_refused_breached_record_ends_completed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"})

        run(resolve_imc_matches, [], params(Collections="breachedDb"))

        results = action_output.results
        # The documented rule for this route: its failure is one row's note and never fails the action.
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert "not granted" not in results.output_message

    def test_a_grant_list_that_cannot_be_read_and_nothing_else_read_says_so(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm_two_routes(gib)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, times=1)
        gib.fail("granted_collections", 503)

        run(resolve_imc_matches, [], params(ID3))

        forum = by_pointer(action_output)[IMC_POINTERS["darkWeb"][0]]
        assert forum["status"] == "failed" and forum["note"] == imc.ROUTE_FORBIDDEN_UNVERIFIED_NOTE.format(
            "darkweb/forums"
        )

    def test_a_grant_list_that_refuses_the_account_ends_the_run_with_the_earlier_rows_kept(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1)  # ACC1 is read, ACC2 refused
        gib.fail("granted_collections", 403)

        run(resolve_imc_matches, [], params())

        results, rows = action_output.results, by_pointer(action_output)
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "rejected the credentials" in (
            results.output_message
        )
        assert rows[ACC1]["status"] == "resolved" and rows[ACC1]["record"] is not None

    def test_a_404_and_a_403_on_one_collection_cost_one_grant_read(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        arm(gib)
        gib.records.pop((self.ROUTE, ACC1))  # ACC1: 404
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1)  # ACC2: 403

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        assert rows[ACC1]["status"] == "gone" and rows[ACC1]["note"] == imc.GONE_NOTE.format(self.ROUTE)
        # A 404 reads no record, so it does not make the 403 "that record's".
        assert rows[ACC2]["status"] == "failed" and rows[ACC2]["note"] == imc.ROUTE_FORBIDDEN_NOTE.format(self.ROUTE)
        assert _grant_reads(gib_session) == 1

    def test_a_403_on_the_breached_route_is_never_called_a_missing_grant(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"}, after=2, times=1)  # the breachedDb pointer

        run(resolve_imc_matches, [], params())

        row = by_pointer(action_output)[BREACH]
        assert row["status"] == "failed" and "not granted" not in row["note"] and "HTTP 403" in row["note"]
