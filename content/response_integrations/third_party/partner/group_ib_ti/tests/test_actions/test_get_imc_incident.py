"""Get IMC Incident: one incident by id, masked, with a case insight."""

from __future__ import annotations

import json

import pytest
import requests
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import get_imc_incident
from group_ib_ti.core.imc import INCIDENT_KEYS, NO_SUMMARY_NOTE
from group_ib_ti.core.masking import SECRET_PLACEHOLDER

from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import (
    IMC_ASSIGNEE_EMAIL,
    IMC_INCIDENT_IDS,
    IMC_RULE_AUTHOR_EMAIL,
    IMC_RULE_QUERY_EMAIL,
    IMC_SUMMARY_EMAIL,
    imc_incident,
    uuid_of,
)
from .enrich_helpers import run

INCIDENT = load_fixture("imc_incident_by_id.json")
INCIDENT_ID = IMC_INCIDENT_IDS[1]
UNKNOWN_ID = uuid_of("unknown-incident")
PLANTED = (IMC_RULE_AUTHOR_EMAIL, IMC_RULE_QUERY_EMAIL, IMC_SUMMARY_EMAIL, IMC_ASSIGNEE_EMAIL, "Nothing here is real")


def params(incident_id: str = INCIDENT_ID) -> dict:
    return {"Incident ID": incident_id}


def paths(gib_session: GroupIBTISession) -> list[str]:
    return [r.request.url.path for r in gib_session.request_history]


def result(action_output: MockActionOutput) -> dict:
    return action_output.results.json_output.json_result


class TestGetImcIncident:
    def test_a_found_incident_is_masked_summarised_and_carries_an_insight(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        gib.set_incident({**INCIDENT, "assignee": {"id": "100062", "email": IMC_ASSIGNEE_EMAIL}})

        with caplog.at_level("DEBUG"):
            run(get_imc_incident, [], {**params(), "Mask sensitive data": "true"})  # Masking is opt-in

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        assert paths(gib_session) == [f"/api/v2/imc/incidents/{INCIDENT_ID}"]  # one GET, no probe for a found incident
        out = result(action_output)
        assert set(out) == INCIDENT_KEYS
        assert out["id"] == INCIDENT_ID and out["found"] is True and out["notes"] == []
        assert out["incident"]["id"] == INCIDENT_ID and out["incident"]["matchCounts"]["total"] == 3
        assert out["ai_summary"]["available"] is True and out["ai_summary"]["level"] == "LEVEL_HIGH"
        assert out["ai_summary"]["title"].startswith("[masked title, ") and out["ai_summary"]["description"].startswith(
            "[masked description, "
        )
        text = json.dumps(out)
        for planted in PLANTED:
            assert planted not in text and planted not in caplog.text, planted
        assert out["incident"]["incidentRuleRevision"]["incidentRule"]["author"]["email"] == SECRET_PLACEHOLDER
        assert out["incident"]["assignee"]["email"] == SECRET_PLACEHOLDER
        # The insight: number, rule name, status, priority / scoring, window, counts, link - never the summary text.
        ((title, content),) = platform.case_insights
        assert "#1" in title and "Synthetic rule 1" in title
        assert "INCIDENT_STATUS_TO_DO" in content and "priority 1" in content and "scoring 100" in content
        assert (
            "3 match(es)" in content
            and "compromisedAccount: 2" in content
            and "breachedDb: 1" in content
            and "gitLeak" not in content
        )
        assert f"https://tap.group-ib.com/imc/incidents?id={INCIDENT_ID}" in content
        assert "Synthetic summary" not in content and "credentials of" not in content
        assert "Synthetic rule" not in caplog.text  # rule names are customer free text: ids only in logs
        assert "IMC incident #1" in results.output_message

    def test_a_null_summary_is_reported_as_unavailable_not_as_an_error(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_incident(imc_incident(2, ai_summary=False))

        run(get_imc_incident, [], params(IMC_INCIDENT_IDS[2]))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        out = result(action_output)
        assert out["ai_summary"] == {"available": False, "level": None, "title": None, "description": None}
        assert (
            out["notes"] == [NO_SUMMARY_NOTE] and "2026-0" not in NO_SUMMARY_NOTE
        )  # no calendar date in the wording here
        assert len(platform.case_insights) == 1

    @pytest.mark.parametrize(
        "match_counts",
        [None, {}, {"total": 3, "byCollection": {"COLLECTION_COMPROMISED_ACCOUNT": 3}}],
        ids=["matchCounts-renamed", "empty-matchCounts", "enum-spelling"],
    )
    def test_counts_that_moved_are_reported_unavailable_never_as_zero_matches(
        self, match_counts, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # Get IMC Incident stays unguarded by design (it shows the incident), but its
        # message and insight stated "0 match(es)" as fact when the counts block moved.
        COUNTS_UNAVAILABLE = "counts unavailable (shape changed)"
        incident = dict(INCIDENT)
        incident.pop("matchCounts")
        if match_counts is None:
            incident["matchTotals"] = {"total": 3}
        else:
            incident["matchCounts"] = match_counts
        gib.set_incident(incident)

        run(get_imc_incident, [], params())

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True, (
            results.output_message
        )
        assert COUNTS_UNAVAILABLE in results.output_message and "0 match(es)" not in results.output_message
        ((_, content),) = platform.case_insights
        assert COUNTS_UNAVAILABLE in content and "0 match(es)" not in content
        notes = result(action_output)["notes"]
        assert any(COUNTS_UNAVAILABLE in note and "matchCounts" in note for note in notes), notes

    def test_an_unknown_id_is_not_found_after_one_nothing_matching_probe(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        run(get_imc_incident, [], params(UNKNOWN_ID))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert paths(gib_session) == [f"/api/v2/imc/incidents/{UNKNOWN_ID}", "/api/v2/imc/incidents/updated"]
        probe = query_params(gib_session.request_history[1].request)
        assert (
            "syncToken" not in probe and probe["filter.updatedAtTo"] < "2010" and "filter.updatedAtFrom" not in probe
        )  # far in the past: nothing matches
        out = result(action_output)
        assert out["found"] is False and out["incident"] == {} and out["ai_summary"]["available"] is False
        assert out["notes"] == ["no such incident (HTTP 404)"]
        assert platform.case_insights == [] and "no such incident" in results.output_message

    @pytest.mark.parametrize("status", [403, 404])
    def test_a_probe_that_fails_names_imc(
        self, status: int, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("imc_updated", status, {"code": 1, "message": "nope"})

        run(get_imc_incident, [], params(UNKNOWN_ID))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert "IMC" in results.output_message and f"HTTP {status}" in results.output_message
        assert "nope" not in results.output_message and "no such incident" not in json.dumps(result(action_output))
        if status == 404:
            assert "/api/v2/" in results.output_message

    @pytest.mark.parametrize(
        ("value", "fragment"),
        [
            ("", "Incident ID is required"),
            ("not-a-uuid", "UUID"),
            (INCIDENT_ID.replace("-", ""), "UUID"),
            ("updated", "reserved"),
            (".", "UUID"),
            ('"' + INCIDENT_ID + '"', "UUID"),
        ],
    )
    def test_a_bad_incident_id_fails_before_any_request_with_result_json(
        self, value: str, fragment: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(get_imc_incident, [], params(value))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and fragment in results.output_message
        assert "Traceback" not in results.output_message and result(action_output)["found"] is False
        assert gib_session.request_history == []

    def test_the_id_is_trimmed_and_matched_case_insensitively(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_incident(INCIDENT)
        run(get_imc_incident, [], params(f"  {INCIDENT_ID.upper()} "))
        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert paths(gib_session) == [f"/api/v2/imc/incidents/{INCIDENT_ID.upper()}"]

    @pytest.mark.parametrize("status", [401, 403])
    def test_credentials_failures_end_failed(
        self, status: int, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.fail("imc_by_id", status, {"code": 1, "message": "Forbidden"})

        run(get_imc_incident, [], params())

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "rejected the credentials" in results.output_message
        )
        if status == 403:
            assert "IMC is not enabled" in results.output_message
        assert len(gib_session.request_history) == 1

    @pytest.mark.parametrize(("status", "phrase"), [(429, "HTTP 429"), (503, "HTTP 503")])
    def test_unavailable_ends_failed(
        self, status: int, phrase: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("imc_by_id", status, {"code": 9, "message": "slow down"})
        run(get_imc_incident, [], params())
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_FAILED
            and phrase in action_output.results.output_message
        )

    @pytest.mark.parametrize(
        ("body", "fragment"),
        [
            ([], "list[0] instead of an object"),
            ({"incidents": []}, "with a string 'id'"),
            ({"id": 42}, "with a string 'id'"),
            (None, "null instead of an object"),
        ],
    )
    def test_a_body_of_the_wrong_shape_is_named(
        self, body, fragment: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("imc_by_id", 200, body)
        run(get_imc_incident, [], params())
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and fragment in results.output_message
            and "Traceback" not in results.output_message
        )

    @pytest.mark.parametrize(
        "exc",
        [
            requests.exceptions.Timeout("synthetic read timeout"),
            requests.exceptions.ConnectionError("synthetic connection drop"),
        ],
        ids=["timeout", "drop"],
    )
    def test_a_transport_fault_ends_failed_with_a_classified_message(
        self, exc: Exception, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_incident(INCIDENT)
        gib.raise_on("imc_by_id", exc, times=1)
        run(get_imc_incident, [], params())
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "Group-IB API" in results.output_message
        assert "synthetic" not in results.output_message and "Traceback" not in results.output_message

    def test_an_oversized_incident_is_omitted_with_a_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The bulk must sit in a field masking keeps: the AI description is masked down to a short placeholder, so a
        # huge description alone never trips the guard. The rule's tags are kept verbatim.
        revision = INCIDENT["incidentRuleRevision"]
        huge = {
            **INCIDENT,
            "incidentRuleRevision": {
                **revision,
                "incidentRule": {**revision["incidentRule"], "tags": ["x" * 50_000] * 20},
            },
        }  # One string is capped at 65,536 chars, so the bulk is many strings under the cap
        gib.set_incident(huge)

        run(get_imc_incident, [], params(), input_context={"max_json_result_size": 1})

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        out = result(action_output)
        assert (
            out["found"] is True
            and out["incident"] == {}
            and out["ai_summary"]["available"] is True
            and out["ai_summary"]["description"] is None
        )
        assert out["notes"] == ["incident body omitted: the result would exceed the platform's JSON size limit"]
        assert len(platform.case_insights) == 1
