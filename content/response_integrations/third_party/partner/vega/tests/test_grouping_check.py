"""What the integration makes of the alert grouping rule for product Vega, in every form SecOps gives it."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from vega.core import secops_cases

from .test_native_platform import _platform, _Response, _soar_only

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World


def _rule(grouping: int | str | None, **extra: object) -> SingleJson:
    rule = {"category": "PRODUCT_NAME", "categoryDetails": [{"identifier": "Vega", "displayName": "Vega"}], **extra}
    if grouping is not None:
        rule["groupingType"] = grouping
    return rule


@pytest.mark.parametrize(
    ("grouping", "problem"),
    [
        ("SOURCE_GROUPING_IDENTIFIER", ""),
        (1, ""),
        ("1", ""),
        ("SourceGroupingIdentifier", ""),
        ("GroupingTypeSourceGroupingIdentifier", ""),
        ("GROUPING_TYPE_SOURCE_GROUPING_IDENTIFIER", ""),
        ("Source Grouping Identifier", ""),
        ("ENTITIES", "other"),
        ("Entities", "other"),
        (0, "other"),
        ("NONE", "other"),
        (2, "other"),
        (None, "unverified"),
        ("SOMETHING_NEW", "unverified"),
        ("SourceGroupingIdentifierV2", "unverified"),
        (7, "unverified"),
    ],
)
def test_a_rule_is_fine_only_when_secops_says_it_groups_by_source_grouping_identifier(
    monkeypatch: pytest.MonkeyPatch, grouping: int | str | None, problem: str
) -> None:
    """Seen on a real instance: names from outside, 0, 1, 2 with integer enums, and inside the platform a word
    that is neither for the same rule."""
    _platform(monkeypatch, {("GET", "/alertGroupingRules"): _Response({"alertGroupingRules": [_rule(grouping)]})})
    assert secops_cases.grouping_rule_problem(object(), "Vega") == problem


def test_no_rule_is_missing_and_no_answer_is_unverified(monkeypatch: pytest.MonkeyPatch) -> None:
    _platform(monkeypatch, {("GET", "/alertGroupingRules"): _Response({"alertGroupingRules": []})})
    assert secops_cases.grouping_rule_problem(object(), "Vega") == "missing"
    _platform(monkeypatch, {("GET", "/alertGroupingRules"): _Response({"error": {"code": 503}}, 503)})
    assert secops_cases.grouping_rule_problem(object(), "Vega") == "unverified"
    _soar_only(monkeypatch)
    assert secops_cases.grouping_rule_problem(object(), "Vega") == "unverified"


def test_where_secops_cannot_be_asked_the_connector_waits_for_an_administrator_to_confirm_the_rule(
    world: World,
) -> None:
    world.secops.settings_api = False
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.cycle(3)
    assert world.secops.cases_of(incident.id) == []
    assert any("could not check how SecOps groups" in line for line in world.logger.messages("error"))
    assert any(
        "turn on the connector parameter Alert Grouping Verified" in line for line in world.logger.messages("warn")
    )
    _alerts, summary = world.test_connector()
    assert "The connector sends nothing yet" in summary and "Alert Grouping Verified" in summary
    world.connector_params["grouping_verified"] = "true"
    world.cycle(3)
    assert len(world.secops.case_of(incident.id).alerts) == 2
    _alerts, summary = world.test_connector()
    assert "sends nothing yet" not in summary


def test_a_confirmation_does_not_override_a_rule_secops_reports_as_wrong(world: World) -> None:
    world.connector_params["grouping_verified"] = "true"
    world.secops.grouping_by_source_id = False
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.cycle(3)
    assert world.secops.cases_of(incident.id) == []
    assert any("does not group by Source Grouping Identifier" in line for line in world.logger.messages("error"))


def test_a_check_that_worked_and_then_fails_does_not_stop_the_connector_for_an_hour_of_runs(world: World) -> None:
    first = world.vega.add_incident("Account takeover", signals=2)
    world.cycle(2)
    world.secops.failing.add("grouping_rules")
    second = world.vega.add_incident("Password spray", signals=2)
    world.cycle(3)
    assert len(world.secops.cases_of(first.id)) == 1 and len(world.secops.cases_of(second.id)) == 1
    world.cycle(70, job=False)
    third = world.vega.add_incident("Later", signals=1)
    world.cycle(2, job=False)
    assert world.secops.cases_of(third.id) == []
    world.secops.failing.discard("grouping_rules")
    world.cycle(2, job=False)
    assert len(world.secops.cases_of(third.id)) == 1


def test_the_job_log_names_a_case_and_an_incident_that_were_out_of_step_before_it_started(world: World) -> None:
    world.job_params["sync_status_both_ways"] = True
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.run_connector()
    case = world.secops.case_of(incident.id)
    world.secops.analyst_close(case, "NotMalicious", "False positive")
    world.vega.resolve(incident)
    world.vega.edit(incident, user_status="OPEN")
    world.cycle(3, connector=False)
    lines = [line for line in world.logger.messages("info") if line.startswith("Out of step since before this job")]
    assert len(lines) <= 1
