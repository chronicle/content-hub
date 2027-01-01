"""The IMC surfaces: Get IMC Incident, Resolve IMC Matches and the IMC connector
deliver data unmasked by default, today's masking with the switch on, and never a value in a log line."""

from __future__ import annotations

import json

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockActionOutput, MockConnectorOutput
from integration_testing.set_meta import set_metadata

from group_ib_ti.actions import get_imc_incident, resolve_imc_matches
from group_ib_ti.connectors import ti_imc_incidents_connector
from group_ib_ti.core.masking import SECRET_PLACEHOLDER

from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..fixtures.generate import (
    IMC_ASSIGNEE_EMAIL,
    IMC_INCIDENT_IDS,
    IMC_POINTERS,
    IMC_RULE_AUTHOR_EMAIL,
    IMC_RULE_QUERY_EMAIL,
    IMC_SUMMARY_EMAIL,
    account_group,
    breached,
    imc_incident,
)
from ..test_connectors.test_ti_imc_incidents_connector import PARAMS as CONNECTOR_PARAMS
from .enrich_helpers import run

INCIDENT = load_fixture("imc_incident_by_id.json")
ID1 = IMC_INCIDENT_IDS[1]
ACC1, ACC2 = IMC_POINTERS["compromisedAccount"]
BREACH = IMC_POINTERS["breachedDb"][0]


def _out(action_output: MockActionOutput) -> dict:
    return action_output.results.json_output.json_result


class TestGetImcIncident:
    def test_by_default_the_incident_and_its_summary_arrive_as_delivered(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        gib.set_incident({**INCIDENT, "assignee": {"id": "100062", "email": IMC_ASSIGNEE_EMAIL}})
        with caplog.at_level("DEBUG"):
            run(get_imc_incident, [], {"Incident ID": IMC_INCIDENT_IDS[1]})
        out = _out(action_output)
        assert out["incident"]["incidentRuleRevision"]["incidentRule"]["author"]["email"] == IMC_RULE_AUTHOR_EMAIL
        assert out["incident"]["assignee"]["email"] == IMC_ASSIGNEE_EMAIL
        assert IMC_SUMMARY_EMAIL in out["ai_summary"]["title"] and IMC_SUMMARY_EMAIL in out["ai_summary"]["description"]
        insights = json.dumps(platform.case_insights)
        message = action_output.results.output_message
        for planted in (IMC_RULE_AUTHOR_EMAIL, IMC_ASSIGNEE_EMAIL, IMC_SUMMARY_EMAIL, IMC_RULE_QUERY_EMAIL):
            assert planted not in caplog.text and planted not in insights and planted not in message, planted

    def test_with_the_switch_on_it_is_masked_as_before(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_incident({**INCIDENT, "assignee": {"id": "100062", "email": IMC_ASSIGNEE_EMAIL}})
        run(get_imc_incident, [], {"Incident ID": IMC_INCIDENT_IDS[1], "Mask sensitive data": "true"})
        out = _out(action_output)
        assert out["incident"]["assignee"]["email"] == SECRET_PLACEHOLDER
        assert out["ai_summary"]["title"].startswith("[masked title, ")
        assert IMC_SUMMARY_EMAIL not in json.dumps(out)


class TestGetImcIncidentCap:
    def test_an_ai_description_over_the_string_cap_is_cut_with_a_marker(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Get IMC Incident's string cap had no test - removing it stayed green.
        long = "s" * 70_000
        gib.set_incident({
            **INCIDENT,
            "aiSummary": {**(INCIDENT.get("aiSummary") or {"level": "HIGH", "title": "t"}), "description": long},
        })
        run(get_imc_incident, [], {"Incident ID": IMC_INCIDENT_IDS[1]})
        out = _out(action_output)
        description = out["ai_summary"]["description"]
        assert description.startswith("s" * 1000) and "[omitted 4464 chars]" in description and long not in description


class TestResolveImcMatches:
    def _arm(self, gib: MockGroupIBTI) -> None:
        gib.set_incident(imc_incident(1))
        gib.set_imc_matches(ID1, "compromised-accounts", [load_fixture("imc_matches_compromisedAccount_page1.json")])
        gib.set_imc_matches(ID1, "breached-db", [load_fixture("imc_matches_breachedDb_page1.json")])
        gib.set_record("compromised/account_group", ACC1, account_group(1))
        gib.set_record("compromised/account_group", ACC2, account_group(2))
        gib.set_record("compromised/breached", BREACH, breached(1))

    def test_by_default_the_resolved_records_arrive_as_delivered(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        self._arm(gib)
        with caplog.at_level("DEBUG"):
            run(resolve_imc_matches, [], {"Incident ID": ID1})
        rows = {r["collection_item_id"]: r for r in _out(action_output)["resolved"]}
        assert rows[ACC1]["record"]["password"] == "Synthetic-Pass-1!"
        assert rows[BREACH]["record"]["password"] == ["Synthetic-Pass-B1!"]
        for planted in ("Synthetic-Pass-1!", "Synthetic-Pass-2!", "Synthetic-Pass-B1!"):
            assert planted not in caplog.text and planted not in action_output.results.output_message

    def test_with_the_switch_on_they_are_masked_as_before(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        self._arm(gib)
        run(resolve_imc_matches, [], {"Incident ID": ID1, "Mask sensitive data": "true"})
        rows = {r["collection_item_id"]: r for r in _out(action_output)["resolved"]}
        assert rows[ACC1]["record"]["password"] == SECRET_PLACEHOLDER and rows[BREACH]["record"]["password"] == [
            SECRET_PLACEHOLDER
        ]


class TestResolvePublicLeak:
    # A resolved public-leak record keeps its dump and
    # matches with the switch on; a secret key elsewhere on the record is still masked.
    def test_with_the_switch_on_a_public_leak_dump_and_its_matches_arrive_as_delivered(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        from ..fixtures.generate import IMC_COLLECTIONS, imc_matches_page, md5, public_leak

        pointer = md5("leak-1")
        incident = imc_incident(1)
        incident["matchCounts"] = {
            "total": 1,
            "byCollection": {key: (1 if key == "publicLeak" else 0) for key in IMC_COLLECTIONS},
        }
        gib.set_incident(incident)
        gib.set_imc_matches(ID1, "public-leaks", [imc_matches_page("publicLeak", [pointer])])
        record = {
            **public_leak(1),
            "id": pointer,
            "linkList": [{**public_leak(1)["linkList"][0], "password": "Stray-Secret-1"}],
        }
        gib.set_record("osi/public_leak", pointer, record)
        with caplog.at_level("DEBUG"):
            run(
                resolve_imc_matches,
                [],
                {"Incident ID": ID1, "Collections": "publicLeak", "Mask sensitive data": "true"},
            )
        rows = {r["collection_item_id"]: r for r in _out(action_output)["resolved"]}
        resolved = rows[pointer]["record"]
        assert resolved["data"] == record["data"] and resolved["matches"] == record["matches"]
        assert resolved["linkList"][0]["password"] == SECRET_PLACEHOLDER
        for planted in ("Pass1", "SYNTHETIC-KEY-1", "Stray-Secret-1"):
            assert planted not in caplog.text and planted not in action_output.results.output_message, planted


class TestResolveCapScope:
    # A resolved report record (threat -> hi/threat) is never string-capped; a resolved
    # forum record still is.
    def test_a_resolved_report_body_arrives_whole_and_a_forum_body_is_capped(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        from group_ib_ti.core.case_feeds import STRING_CAP

        from ..fixtures.generate import forums, threat_report
        from .test_resolve_imc_matches import ID3, arm_two_routes

        arm_two_routes(gib)
        body = "d" * 150_000
        gib.set_record("hi/threat", IMC_POINTERS["threat"][0], {**threat_report("hi/threat"), "description": body})
        gib.set_record("darkweb/forums", IMC_POINTERS["darkWeb"][0], {**forums(1), "message": "m" * (STRING_CAP + 100)})
        run(resolve_imc_matches, [], {"Incident ID": ID3})
        rows = {r["collection_item_id"]: r for r in _out(action_output)["resolved"]}
        assert rows[IMC_POINTERS["threat"][0]]["record"]["description"] == body
        assert rows[IMC_POINTERS["darkWeb"][0]]["record"]["message"].endswith("[omitted 100 chars]")


class TestImcConnector:
    def _run(self, params: dict) -> None:
        set_metadata(parameters=params, external_context=MockExternalContext())(ti_imc_incidents_connector.main)()

    def test_by_default_the_rule_query_and_summary_title_arrive_as_delivered_and_never_in_the_log(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        gib.set_imc_pages([load_fixture("imc_incidents_page.json")])
        with caplog.at_level("DEBUG"):
            self._run(CONNECTOR_PARAMS)
        first = connector_output.results.json_output.alerts[0]
        (event,) = first.events
        assert IMC_RULE_QUERY_EMAIL in event["collectionRules_breachedDb_query"]
        assert IMC_SUMMARY_EMAIL in event["aiSummary_title"]
        assert IMC_RULE_QUERY_EMAIL not in caplog.text and IMC_SUMMARY_EMAIL not in caplog.text
        assert IMC_SUMMARY_EMAIL not in first.name and IMC_SUMMARY_EMAIL not in first.rule_generator

    def test_with_the_switch_on_they_are_masked_as_before(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_imc_pages([load_fixture("imc_incidents_page.json")])
        self._run({**CONNECTOR_PARAMS, "Mask sensitive data": "true"})
        (event,) = connector_output.results.json_output.alerts[0].events
        assert event["collectionRules_breachedDb_query"].startswith("[masked query, ") and event[
            "aiSummary_title"
        ].startswith("[masked title, ")

    def test_toggling_the_switch_resumes_the_stored_token(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        # The switch is not in filter_fingerprint - turning it on keeps the sync
        # token;
        # it is never read as a filter change (a first-run re-sync would re-deliver every incident in the window).
        from group_ib_ti.core.imc import FILTERS_CHANGED

        context = MockExternalContext()
        gib.set_imc_pages([load_fixture("imc_incidents_page.json")])
        set_metadata(parameters=CONNECTOR_PARAMS, external_context=context)(ti_imc_incidents_connector.main)()
        from ..test_connectors.test_ti_imc_incidents_connector import IMC_PAGE_TOKEN as token

        gib.set_imc_pages([load_fixture("imc_incidents_empty_delta.json")])
        gib.imc_requests.clear()
        with caplog.at_level("INFO"):
            set_metadata(parameters={**CONNECTOR_PARAMS, "Mask sensitive data": "true"}, external_context=context)(
                ti_imc_incidents_connector.main
            )()
        (only,) = gib.imc_requests
        assert only["syncToken"] == token and "filter.updatedAtFrom" not in only
        assert FILTERS_CHANGED not in caplog.text


class TestSwitchLogLine:
    # Every surface logs one INFO line stating the switch; these two IMC actions did not.
    @pytest.mark.parametrize(("setting", "word"), [(None, "off"), ("true", "on"), ("false", "off")])
    def test_get_imc_incident_logs_the_setting(
        self, setting, word, action_output: MockActionOutput, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        gib.set_incident(INCIDENT)
        params = {"Incident ID": ID1, **({"Mask sensitive data": setting} if setting else {})}
        with caplog.at_level("INFO"):
            run(get_imc_incident, [], params)
        assert f"Mask sensitive data: {word}" in caplog.text

    @pytest.mark.parametrize(("setting", "word"), [(None, "off"), ("true", "on")])
    def test_resolve_imc_matches_logs_the_setting(
        self, setting, word, action_output: MockActionOutput, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        TestResolveImcMatches()._arm(gib)
        params = {"Incident ID": ID1, **({"Mask sensitive data": setting} if setting else {})}
        with caplog.at_level("INFO"):
            run(resolve_imc_matches, [], params)
        assert f"Mask sensitive data: {word}" in caplog.text
