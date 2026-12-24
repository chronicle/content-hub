"""The job's time budget, large cases, cases without the Vega tag, and quiet once in step."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from vega.tests.sim.modules import constants, job_step_modules

if TYPE_CHECKING:
    import pytest
    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World

JOB_ID = "Vega - Sync Cases_job-1"
VEGA_WRITES = ("updateIncidents", "updateAlerts", "mergeIncidents")
SECOPS_WRITES = (
    "set_description",
    "set_title",
    "add_tags",
    "remove_tag",
    "set_alert_priority",
    "merge_cases",
    "reopen_case",
    "add_comment",
    "create_insight",
    "change_priority",
    "assign_case",
    "close_case",
)


def _index(world: World) -> SingleJson:
    return json.loads(world.secops.job_context[(JOB_ID, constants.JOB_INDEX_CONTEXT_KEY)])


def _signal_alerts(case: object) -> object:
    return [alert for alert in case.alerts if ":signal:" in alert.ticket_id]


def _one_case(world: World, **fields: object) -> tuple[object, object]:
    incident = world.vega.add_incident("Account takeover", signals=2, **fields)
    world.settle()
    return incident, world.secops.case_of(incident.id)


def _writes_during(world: World, minutes: int) -> list[str]:
    vega_before, secops_before = len(world.vega.calls), len(world.secops.calls)
    world.cycle(minutes)
    writes = [operation for _at, operation in world.vega.calls[vega_before:] if operation in VEGA_WRITES]
    writes += [name for name in world.secops.calls[secops_before:] if name in SECOPS_WRITES]
    return writes


def test_a_run_that_ends_at_its_time_budget_posts_each_insight_once(world: World) -> None:
    """No fault injected: cases need several Vega writes, so a run reaches its budget inside a case."""
    incidents = [world.vega.add_incident(f"Incident {index}", signals=1) for index in range(60)]
    world.cycle(4, job=False)
    for case in world.secops.live_cases():
        for note in range(4):
            world.secops.analyst_comment(case, f"Triage note {note} for case {case.id}")
    world.cycle(30)
    assert any("remaining cases sync on the next run" in line for line in world.logger.messages("info"))
    assert all(len(row.comments) == 4 for row in incidents), "not settled"
    doubled = [case.id for case in world.secops.live_cases() if len(case.insights) > 1]
    assert not doubled, f"{len(doubled)} case(s) carry the same insight more than once: {doubled[:10]}"


def test_cases_split_by_the_secops_alert_limit_do_not_stall_the_job(world: World) -> None:
    """SecOps starts a new case when a case is full; the job merges it back and keeps the merged-away case queued."""
    world.secops.max_alerts_per_case = 20
    noisy = [world.vega.add_incident(f"Noisy {index}", signals=20) for index in range(6)]
    world.cycle(8)
    for _round in range(10):
        for incident in noisy:
            world.vega.attach_signal(incident)
        world.cycle(3)
    assert all(len(world.secops.cases_of(incident.id)) == 1 for incident in noisy)
    victim = world.vega.add_incident("Later incident", signals=1)
    world.cycle(6)
    case = world.secops.case_of(victim.id)
    world.secops.analyst_close(case, "Malicious")
    world.cycle(15)
    index = _index(world)
    assert victim.user_status == "RESOLVED", f"pending={len(index['pending'])} tracked={len(index['cases'])}"


def test_vega_changes_queued_in_a_run_that_fails_are_synced_later(world: World) -> None:
    incident, case = _one_case(world)
    world.vega.edit(incident, severity="CRITICAL")
    world.vega.failing_operations["getAlerts"] = "internal error"
    world.cycle(2, connector=False)
    world.vega.failing_operations.clear()
    world.cycle(3)
    assert case.priority == 100


def test_vega_comments_on_many_open_cases_all_arrive(world: World) -> None:
    incidents = [world.vega.add_incident(f"Incident {index}", signals=1) for index in range(130)]
    world.cycle(12)
    for incident in incidents:
        world.vega.add_comment(incident, f"Note on {incident.display_id}")
    world.cycle(12)
    missing = [row.display_id for row in incidents if not world.secops.case_of(row.id).comments]
    assert not missing, len(missing)


def test_a_new_case_without_the_vega_tag_is_synced(world: World) -> None:
    """The job lists SecOps cases by the 'Vega' tag; AlertInfo has no case_tags field in the SDK."""
    world.secops.tag_rule = False
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.cycle(10)
    case = world.secops.case_of(incident.id)
    assert case.insights and case.priority == 100 and case.name == "[Malicious] Account takeover"


def test_cases_of_other_products_are_opened_only_until_the_tag_rule_is_seen_to_work(world: World) -> None:
    """Opening every untagged case of a busy environment for ever would cost two SecOps requests per case."""
    from vega.tests.sim.secops import Case

    def other_product_case(case_id: int) -> None:
        world.secops.cases[case_id] = Case(
            id=case_id,
            name="Phishing email",
            environment="Default Environment",
            created_ms=world.vega.now_ms,
            updated_ms=world.vega.now_ms,
        )

    other_product_case(5001)
    world.cycle(2)
    assert world.secops.calls.count("get_case") == 1, "an untagged case is opened once while the rule is unproven"
    world.vega.add_incident("Account takeover", signals=1)
    world.settle()
    reads = world.secops.calls.count("get_case")
    for case_id in range(5002, 5012):
        other_product_case(case_id)
    world.cycle(3)
    assert world.secops.calls.count("get_case") == reads


def test_alert_fifty_six_changes_neither_the_case_priority_nor_vegas_severity(world: World) -> None:
    world.secops.max_alerts_per_case = 90
    world.connector_params["max_alerts_in_case"] = "90"
    incident = world.vega.add_incident("Account takeover", signals=55, severity="MEDIUM")
    world.cycle(8)
    case = world.secops.case_of(incident.id)
    assert len(case.alerts) == 55 and case.priority == 80
    world.vega.attach_signal(incident, severity="CRITICAL")
    world.cycle(6)
    assert len(case.alerts) == 56 and case.priority == 80
    assert incident.severity == "MEDIUM"


def test_nothing_is_written_once_everything_is_in_step(world: World) -> None:
    """Assorted states that could ping-pong; after settling, twenty more minutes must write nothing."""
    plain, plain_case = _one_case(world)
    role, role_case = _one_case(world, assignees=["dana@example.com"])
    world.secops.analyst_assign(role_case, "@Tier2")
    two, two_case = _one_case(world, assignees=["dana@example.com", "omar@example.com"])
    world.secops.analyst_assign(two_case, "u-omar")
    info, info_case = _one_case(world)
    world.secops.analyst_set_priority(info_case, -1)
    unknown, unknown_case = _one_case(world, assignees=["nobody@example.com"])
    closed, closed_case = _one_case(world)
    world.secops.analyst_close(closed_case, "Maintenance")
    resolved, resolved_case = _one_case(world)
    world.vega.resolve(resolved, "BENIGN")
    alert_case_incident, alert_case = _one_case(world)
    alert_case.alerts[0].priority = 100
    world.secops._touch(alert_case)
    world.vega.add_comment(plain, "A Vega note")
    world.secops.analyst_comment(plain_case, "A SecOps note")
    world.cycle(20)
    writes = _writes_during(world, 20)
    assert not writes, writes


def test_an_analyst_tag_equal_to_a_vega_label_survives_the_label_removal_while_tags_travel_one_way(
    world: World,
) -> None:
    world.job_params["sync_tags_both_ways"] = False
    incident, case = _one_case(world)
    world.secops.analyst_add_tag(case, "vip")
    world.settle()
    world.vega.edit(incident, labels=["vip"])
    world.settle()
    world.vega.edit(incident, labels=[])
    world.settle()
    assert "vip" in case.tags


def test_the_index_stays_small_for_cases_that_fail_on_first_touch(world: World) -> None:
    world.secops.failing.add("fetch_comments")
    for index in range(5):
        world.vega.add_incident(f"Incident {index}", signals=1)
    world.cycle(6)
    empty = [case_id for case_id, entry in _index(world)["cases"].items() if not entry.get("i")]
    assert not empty, empty


def test_the_tag_sweep_reads_many_open_cases_in_few_searches_and_finds_a_new_tag_in_one_run(world: World) -> None:
    incidents = [world.vega.add_incident(f"Incident {number}", signals=1) for number in range(450)]
    world.cycle(30)
    cases = [world.secops.case_of(incident.id) for incident in incidents]
    assert all(case is not None for case in cases)
    world.cycle(2)
    before = world.secops.calls.count("list_cases")
    world.run_job()
    # One search for modified cases, and one per 200 open cases for their tags.
    assert world.secops.calls.count("list_cases") - before == 1 + 3
    world.secops.analyst_add_tag(cases[321], "escalated-to-ir")
    world.wait(60)
    world.run_job()
    assert "escalated-to-ir" in incidents[321].labels


def test_past_a_thousand_open_cases_the_tag_sweep_takes_turns(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(job_step_modules["discovery"], "_TAG_SWEEP_BATCH", 20)
    incidents = [world.vega.add_incident(f"Incident {number}", signals=1) for number in range(130)]
    world.cycle(12)
    cases = [world.secops.case_of(incident.id) for incident in incidents]
    world.cycle(2)
    before = world.secops.calls.count("list_cases")
    world.run_job()
    assert world.secops.calls.count("list_cases") - before == 1 + 5
    world.secops.analyst_add_tag(cases[-1], "escalated-to-ir")
    for _ in range(3):
        world.wait(60)
        world.run_job()
    assert "escalated-to-ir" in incidents[-1].labels
