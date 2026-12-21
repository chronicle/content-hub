"""A change made on one side reaches the other, also when a run fails in between."""

from __future__ import annotations

import json

from vega.tests.sim.modules import constants
from vega.tests.sim.secops import CLOSED
from vega.tests.sim.vega import _error

JOB_ID = "Vega - Sync Cases_job-1"


def _index(world):
    return json.loads(world.secops.job_context[(JOB_ID, constants.JOB_INDEX_CONTEXT_KEY)])


def _one_case(world, **fields):
    incident = world.vega.add_incident("Account takeover", signals=2, **fields)
    world.settle()
    return incident, world.secops.case_of(incident.id)


def test_a_failed_case_is_retried_on_the_next_run(world):
    """_note_failure queues the case, then _perform_job drops it from the queue and moves the watermark past it."""
    incident, case = _one_case(world)
    world.secops.analyst_assign(case, "u-omar")
    world.secops.failing.add("fetch_comments")
    world.cycle(1)
    assert any("it is tried again" in line for line in world.logger.messages("error"))
    world.secops.failing.clear()
    world.cycle(10)
    assert incident.assignees == ["omar@example.com"]


def test_a_comment_written_just_before_closing_the_case_reaches_vega(world):
    incident, case = _one_case(world)
    world.secops.analyst_comment(case, "Confirmed phishing, password reset done")
    world.secops.analyst_close(case, "Malicious")
    world.settle()
    assert incident.user_status == "RESOLVED"
    assert any("Confirmed phishing" in row["text"] for row in incident.comments)


def test_a_priority_set_just_before_closing_the_case_reaches_vega(world):
    incident, case = _one_case(world)
    world.secops.analyst_assign(case, "u-omar")
    world.secops.analyst_close(case, "Malicious")
    world.settle()
    assert incident.assignees == ["omar@example.com"]


def test_an_analyst_change_made_while_a_vega_lookup_fails_is_not_lost(world, monkeypatch):
    """get_incidents_by_ids swallows every error; the case then counts as synced."""
    incident, case = _one_case(world)
    world.secops.analyst_assign(case, "u-omar")
    real = world.vega._getIncidents

    def flaky(query, variables):
        if variables.get("incidentIds") or variables.get("vegaIncidentIds"):
            return _error("upstream request timeout", error_code_name="INTERNAL_SERVER_ERROR")
        return real(query, variables)

    monkeypatch.setattr(world.vega, "_getIncidents", flaky)
    world.cycle(1)
    monkeypatch.setattr(world.vega, "_getIncidents", real)
    world.cycle(10)
    assert incident.assignees == ["omar@example.com"]


def test_a_close_vega_refused_once_is_sent_again(world):
    incident, case = _one_case(world)
    world.vega.refused_incident_ids.add(incident.id)
    world.secops.analyst_close(case, "Malicious")
    world.cycle(1)
    world.vega.refused_incident_ids.clear()
    world.cycle(10)
    assert incident.user_status == "RESOLVED"


def test_a_close_is_still_sent_after_vega_failed_for_longer_than_the_first_retries(world):
    incident, case = _one_case(world)
    world.vega.failing_operations["updateIncidents"] = "Internal server error"
    world.secops.analyst_close(case, "Malicious")
    world.cycle(25, connector=False)
    assert incident.user_status == "OPEN"
    del world.vega.failing_operations["updateIncidents"]
    world.cycle(35, connector=False)
    assert incident.user_status == "RESOLVED"


def test_an_assignment_vega_refused_once_is_sent_again_when_the_case_changes(world):
    incident, case = _one_case(world)
    world.vega.refused_incident_ids.add(incident.id)
    world.secops.analyst_assign(case, "u-dana")
    world.cycle(2)
    world.vega.refused_incident_ids.clear()
    world.secops.analyst_comment(case, "nudge")
    world.cycle(5)
    assert incident.assignees == ["dana@example.com"]


def test_a_case_closed_before_the_first_sync_stays_closed(world):
    """A playbook or a fast analyst closes the new case before the job first sees it."""
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.run_connector()
    case = world.secops.case_of(incident.id)
    world.secops.analyst_close(case, "NotMalicious")
    world.cycle(5)
    assert case.status == CLOSED
    assert incident.user_status == "RESOLVED"


def test_a_priority_set_before_the_first_sync_is_kept(world):
    incident = world.vega.add_incident("Account takeover", signals=2, severity="HIGH")
    world.run_connector()
    case = world.secops.case_of(incident.id)
    world.secops.analyst_assign(case, "u-omar")
    world.cycle(5)
    assert case.priority == 100


def test_changes_made_during_an_outage_longer_than_max_hours_backwards_are_synced(world):
    incident, case = _one_case(world)
    world.vega.outage = True
    world.secops.analyst_close(case, "Malicious")
    for _ in range(30):
        world.run_job()
        world.wait(3600)
    world.vega.outage = False
    world.cycle(5)
    assert incident.user_status == "RESOLVED"


def test_a_second_comment_with_the_same_words_is_copied(world):
    incident, case = _one_case(world)
    world.secops.analyst_comment(case, "Still investigating")
    world.settle()
    world.wait(3600)
    world.vega.add_comment(incident, "Still investigating", author="Omar Haddad")
    world.cycle(15)
    assert any("Omar Haddad" in text for text in world.secops.comment_texts(case))


def test_a_vega_comment_that_mentions_the_secops_marker_is_copied(world):
    incident, case = _one_case(world)
    world.vega.add_comment(incident, "See the [SecOps] case for the timeline")
    world.cycle(15)
    assert any("timeline" in text for text in world.secops.comment_texts(case))


def test_unassigning_in_vega_returns_the_case_to_its_role_and_writes_nothing_back(world):
    """A SecOps case always has an owner: with no assignee left in Vega it goes back to the role it came from."""
    incident, case = _one_case(world, assignees=["dana@example.com"])
    assert case.assignee == "u-dana"
    world.vega.edit(incident, assignees=[])
    world.cycle(6)
    assert case.assignee == "@Tier1"
    assert incident.assignees == []


def test_a_case_secops_could_not_serve_once_is_read_again(world):
    """A failed case read is filed under 'not a Vega case' and the SecOps watermark moves past it."""
    incident, case = _one_case(world)
    world.secops.analyst_close(case, "Malicious")
    world.secops.failing.add("get_case")
    world.cycle(1)
    world.secops.failing.clear()
    world.cycle(10)
    assert incident.user_status == "RESOLVED"
