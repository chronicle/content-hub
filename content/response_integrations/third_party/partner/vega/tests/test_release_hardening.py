"""The last pass before the release: signals Vega's id lookup leaves out, signals that join a full case whenever
they were created, merges that would put more alerts into a case than SecOps groups into one, entities across
a merge, and what SecOps does with a signal for a closed case, in both of its settings."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from vega.tests.sim.world import World


def _notes(world: World, case: object, words: str = "not in this case") -> list[str]:
    return [text for text in world.secops.comment_texts(case) if words in text]


def _full_case(world: World, limit: int = 5, extra: int = 3) -> tuple[object, object]:
    world.secops.max_alerts_per_case = limit
    incident = world.vega.add_incident("Noisy", signals=limit + extra)
    world.settle()
    case = world.secops.case_of(incident.id)
    assert len(case.alerts) == limit
    return incident, case


# ---------------------------------------------------------------------- signals an id lookup leaves out


def test_a_signal_of_a_detection_in_test_mode_arrives_with_its_details(world: World) -> None:
    """Vega answers an id lookup without test-mode signals unless asked for any origin."""
    incident = world.vega.add_incident("Account takeover", signals=1)
    quiet = world.vega.attach_signal(incident, test_mode=True, severity="CRITICAL")
    world.settle()
    case = world.secops.case_of(incident.id)
    alert = next(alert for alert in case.alerts if alert.ticket_id.endswith(quiet.id))
    assert alert.extensions["vega_signal_id"] == quiet.display_id
    assert alert.extensions["vega_signal_severity"] == "CRITICAL" and alert.extensions["Severity"] == "Critical"


def test_on_a_stack_without_the_origin_filter_such_a_signal_still_arrives_and_the_log_says_it_is_brief(
    world: World,
) -> None:
    world.vega.knows_origin_filter = False
    incident = world.vega.add_incident("Account takeover", signals=1)
    quiet = world.vega.attach_signal(incident, test_mode=True)
    world.settle()
    case = world.secops.case_of(incident.id)
    assert len(case.alerts) == 2 and any(alert.ticket_id.endswith(quiet.id) for alert in case.alerts)
    assert any("did not return 1 signal(s) asked for by id" in line for line in world.logger.messages("warn"))
    assert not world.job_failures


# ---------------------------------------------------------------------- signals outside a full case


def test_an_older_signal_that_joins_a_full_case_is_named(world: World) -> None:
    incident, case = _full_case(world)
    world.wait(3600)
    older = world.vega.add_signal("Credential dumping", severity="CRITICAL", created_ms=case.created_ms - 600_000)
    world.vega.attach_signal(incident, older)
    world.cycle(6)
    (note,) = _notes(world, case)
    assert older.display_id in note and "1 high-severity or escalated signal" in note


def test_the_signals_left_out_when_the_case_opened_are_never_named(world: World) -> None:
    incident, case = _full_case(world, extra=40)
    world.vega.touch(incident)
    world.cycle(10)
    assert not _notes(world, case)
    assert world.case_state(case.id)["left_out_base"] == 1 and len(world.case_state(case.id)["left_out"]) == 40


def test_a_signal_vega_does_not_return_is_counted_in_the_comment_and_asked_for_once(world: World) -> None:
    world.vega.knows_origin_filter = False
    incident, case = _full_case(world)
    world.vega.attach_signal(incident, test_mode=True, severity="CRITICAL")
    loud = world.vega.attach_signal(incident, severity="HIGH")
    world.cycle(8)
    (note,) = _notes(world, case)
    assert loud.display_id in note and "1 signal whose details Vega did not return" in note
    world.vega.touch(incident)
    world.cycle(8)
    assert len(_notes(world, case)) == 1


def test_an_incident_with_more_signals_outside_the_case_than_a_case_remembers_says_so_once(world: World) -> None:
    incident, case = _full_case(world)
    for _ in range(1300):
        world.vega.attach_signal(incident, severity="LOW")
    world.cycle(40)
    said = _notes(world, case, "than the integration follows for one case")
    assert len(said) == 1 and world.case_state(case.id)["left_out_base"] == 2
    world.vega.attach_signal(incident, severity="CRITICAL")
    world.cycle(8)
    assert len(_notes(world, case, "than the integration follows for one case")) == 1
    assert not incident.comments


# ---------------------------------------------------------------------- a merge above SecOps's limit


def _two_cases_of_one_incident(world: World, limit: int = 6) -> tuple[object, object, object]:
    world.secops.max_alerts_per_case = limit
    first = world.vega.add_incident("Phishing wave", signals=4)
    second = world.vega.add_incident("Mailbox rules", signals=4)
    world.settle()
    merged = world.vega.merge([second], target=first)
    return first, second, merged


def test_when_secops_refuses_a_merge_above_its_limit_both_cases_stay_and_say_so(world: World) -> None:
    world.secops.merge_refuses_over_limit = True
    first, second, merged = _two_cases_of_one_incident(world)
    world.cycle(12)
    cases = world.secops.live_cases()
    assert len(cases) == 2
    for case in cases:
        (note,) = _notes(world, case, "They stay two cases")
        assert "together they hold 8 alerts, and one case holds at most 6" in note
    attempts = world.secops.calls.count("merge_cases")
    world.vega.touch(merged)
    world.cycle(12)
    assert world.secops.calls.count("merge_cases") == attempts
    assert attempts == 3
    assert all(len(_notes(world, case, "They stay two cases")) == 1 for case in world.secops.live_cases())
    assert not any("They stay two cases" in row["text"] for row in merged.comments)
    assert not world.job_failures


def test_when_secops_takes_a_merge_above_its_limit_there_is_one_case_and_no_alert_is_added_to_it(world: World) -> None:
    first, second, merged = _two_cases_of_one_incident(world)
    world.cycle(12)
    (case,) = world.secops.live_cases()
    assert len(case.alerts) == 8
    loud = world.vega.attach_signal(merged, severity="CRITICAL")
    world.cycle(8)
    assert len(world.secops.live_cases()) == 1 and len(case.alerts) == 8
    (note,) = _notes(world, case)
    assert loud.display_id in note


# ---------------------------------------------------------------------- entities across a merge


def test_entities_of_a_merged_case_are_not_added_a_second_time(world: World) -> None:
    assets = [{"type": "USERNAME", "value": "a.hickman@example.com"}]
    indicators = [{"type": "IP", "value": "203.0.113.41"}]
    first = world.vega.add_incident("Phishing wave", signals=2, assets=assets, observables=indicators)
    second = world.vega.add_incident("Mailbox rules", signals=2, assets=assets, observables=indicators)
    world.settle()
    assert world.secops.calls.count("add_entity") == 4
    world.vega.merge([second], target=first)
    world.cycle(10)
    (case,) = world.secops.live_cases()
    assert world.secops.calls.count("add_entity") == 4
    assert sorted(set(world.secops.added_entities(case))) == [
        ("203.0.113.41", "ADDRESS"),
        ("a.hickman@example.com", "USERUNIQNAME"),
    ]


# ---------------------------------------------------------------------- a signal for a closed case


@pytest.mark.parametrize("reopens", [False, True], ids=["SecOps opens a new case", "SecOps reopens the closed case"])
def test_a_signal_for_an_incident_whose_case_an_analyst_closed_ends_in_one_open_case(
    world: World, reopens: bool
) -> None:
    """With the status switch off a closed case leaves its incident open in Vega, so signals keep coming."""
    world.secops.reopen_closed_on_grouping = reopens
    world.job_params["sync_status_both_ways"] = False
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.settle()
    closed = world.secops.case_of(incident.id)
    world.secops.analyst_close(closed, "NotMalicious", "False positive")
    world.settle()
    assert incident.user_status == "OPEN"
    late = world.vega.attach_signal(incident, severity="HIGH")
    world.cycle(6)
    open_cases = [case for case in world.secops.cases_of(incident.id) if case.status == 1]
    assert len(open_cases) == 1
    assert any(alert.ticket_id.endswith(late.id) for alert in open_cases[0].alerts)
    assert (open_cases[0].id == closed.id) is reopens
    assert open_cases[0].name == "[Malicious] Account takeover"
    assert not world.job_failures
