"""A change made on one side reaches the other, also when a run fails in between."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Never

import pytest

from vega.tests.sim.modules import constants, job_step_modules, manager_module
from vega.tests.sim.secops import CLOSED
from vega.tests.sim.vega import _error

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World

JOB_ID = "Vega - Sync Cases_job-1"


def _index(world: World) -> object:
    return json.loads(world.secops.job_context[(JOB_ID, constants.JOB_INDEX_CONTEXT_KEY)])


def _one_case(world: World, **fields: object) -> tuple[object, object]:
    incident = world.vega.add_incident("Account takeover", signals=2, **fields)
    world.settle()
    return incident, world.secops.case_of(incident.id)


def test_a_failed_case_is_retried_on_the_next_run(world: World) -> None:
    """_note_failure queues the case, then _perform_job drops it from the queue and moves the watermark past it."""
    incident, case = _one_case(world)
    world.secops.analyst_assign(case, "u-omar")
    world.secops.failing.add("fetch_comments")
    world.cycle(1)
    assert any("it is tried again" in line for line in world.logger.messages("error"))
    world.secops.failing.clear()
    world.cycle(10)
    assert incident.assignees == ["omar@example.com"]


def test_a_comment_written_just_before_closing_the_case_reaches_vega(world: World) -> None:
    incident, case = _one_case(world)
    world.secops.analyst_comment(case, "Confirmed phishing, password reset done")
    world.secops.analyst_close(case, "Malicious")
    world.settle()
    assert incident.user_status == "RESOLVED"
    assert any("Confirmed phishing" in row["text"] for row in incident.comments)


def test_a_priority_set_just_before_closing_the_case_reaches_vega(world: World) -> None:
    incident, case = _one_case(world)
    world.secops.analyst_assign(case, "u-omar")
    world.secops.analyst_close(case, "Malicious")
    world.settle()
    assert incident.assignees == ["omar@example.com"]


def test_an_analyst_change_made_while_a_vega_lookup_fails_is_not_lost(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """get_incidents_by_ids swallows every error; the case then counts as synced."""
    incident, case = _one_case(world)
    world.secops.analyst_assign(case, "u-omar")
    real = world.vega._getIncidents

    def flaky(query: str, variables: SingleJson) -> SingleJson:
        if variables.get("incidentIds") or variables.get("vegaIncidentIds"):
            return _error("upstream request timeout", error_code_name="INTERNAL_SERVER_ERROR")
        return real(query, variables)

    monkeypatch.setattr(world.vega, "_getIncidents", flaky)
    world.cycle(1)
    monkeypatch.setattr(world.vega, "_getIncidents", real)
    world.cycle(10)
    assert incident.assignees == ["omar@example.com"]


def test_a_close_vega_refused_once_is_sent_again(world: World) -> None:
    incident, case = _one_case(world)
    world.vega.refused_incident_ids.add(incident.id)
    world.secops.analyst_close(case, "Malicious")
    world.cycle(1)
    world.vega.refused_incident_ids.clear()
    world.cycle(10)
    assert incident.user_status == "RESOLVED"


def test_a_close_is_still_sent_after_vega_failed_for_longer_than_the_first_retries(world: World) -> None:
    incident, case = _one_case(world)
    world.vega.failing_operations["updateIncidents"] = "Internal server error"
    world.secops.analyst_close(case, "Malicious")
    world.cycle(25, connector=False)
    assert incident.user_status == "OPEN"
    del world.vega.failing_operations["updateIncidents"]
    world.cycle(35, connector=False)
    assert incident.user_status == "RESOLVED"


def _runs_45_minutes_apart(world: World, runs: int) -> None:
    for _ in range(runs):
        world.cycle(1, connector=False)
        world.wait(45 * 60)


def test_a_close_is_sent_after_vega_refused_writes_for_two_days(world: World) -> None:
    """A closed case never changes again: once the job stops trying, its Vega incident stays open for good."""
    incident, case = _one_case(world)
    world.vega.failing_operations["updateIncidents"] = "Internal server error"
    world.secops.analyst_close(case, "Malicious")
    _runs_45_minutes_apart(world, 70)
    assert incident.user_status == "OPEN"
    del world.vega.failing_operations["updateIncidents"]
    _runs_45_minutes_apart(world, 16)
    assert incident.user_status == "RESOLVED"


def test_a_close_made_while_vega_could_not_be_read_for_twenty_minutes_is_sent_afterwards(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    incident, case = _one_case(world)
    served = world.vega._getIncidents

    def fails_by_id(query: str, variables: SingleJson) -> SingleJson:
        if variables.get("incidentIds") or variables.get("vegaIncidentIds"):
            return _error("Internal server error", error_code_name="INTERNAL_SERVER_ERROR")
        return served(query, variables)

    monkeypatch.setattr(world.vega, "_getIncidents", fails_by_id)
    world.secops.analyst_close(case, "Malicious")
    world.cycle(20, connector=False)
    assert incident.user_status == "OPEN"
    monkeypatch.setattr(world.vega, "_getIncidents", served)
    world.cycle(25, connector=False)
    assert incident.user_status == "RESOLVED"


def test_a_case_that_waits_for_a_slow_retry_does_not_hold_back_the_listing_of_changed_cases(world: World) -> None:
    """The job lists the cases modified after its saved time. A case that waits for weeks must not pin it."""
    _incident, case = _one_case(world)
    world.vega.failing_operations["updateIncidents"] = "Internal server error"
    world.secops.analyst_close(case, "Malicious")
    _runs_45_minutes_apart(world, 70)
    assert int(world.secops.job_context[(JOB_ID, world._soar_job.TIMESTAMP_KEY)]) >= case.updated_ms


def _closure_unreadable(world: World) -> SingleJson:
    served = world._soar_job.get_case_closure_details
    outage = {"on": True}

    def get_case_closure_details(case_ids: list[str]) -> list[SingleJson] | None:
        if outage["on"]:
            raise RuntimeError("502 Server Error: Bad Gateway")
        return served(case_ids)

    world._soar_job.get_case_closure_details = get_case_closure_details
    return outage


def test_the_verdict_of_a_close_reaches_vega_once_secops_tells_how_the_case_was_closed(world: World) -> None:
    """The close reason is the analyst's verdict. SecOps could not tell it for ten minutes."""
    incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
    world.secops.analyst_close(case, "NotMalicious", "Legit action", "Confirmed with the user.")
    outage = _closure_unreadable(world)
    world.cycle(10, connector=False)
    assert incident.user_status == "RESOLVED"
    assert incident.analyst_verdict is None
    outage["on"] = False
    world.cycle(35, connector=False)
    assert incident.analyst_verdict == "BENIGN"
    assert incident.user_status == "RESOLVED"


def test_a_verdict_given_in_vega_after_the_close_is_not_replaced_by_the_late_close_reason(world: World) -> None:
    incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
    world.secops.analyst_close(case, "NotMalicious", "Legit action", "Confirmed with the user.")
    outage = _closure_unreadable(world)
    world.cycle(10, connector=False)
    world.vega.edit(incident, analyst_verdict="MALICIOUS")
    outage["on"] = False
    world.cycle(35, connector=False)
    assert incident.analyst_verdict == "MALICIOUS"


def test_a_late_close_reason_that_agrees_with_the_verdict_changes_nothing(world: World) -> None:
    """The incident is resolved by then, so the verdict it keeps has no resolution left to give a reason to."""
    incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
    world.secops.analyst_close(case, "Malicious", "Phishing", "Credentials reset")
    outage = _closure_unreadable(world)
    world.cycle(10, connector=False)
    outage["on"] = False
    world.cycle(35, connector=False)
    assert incident.user_status == "RESOLVED"
    assert world.vega.verdicts_received == []
    assert incident.verdict == "SUSPICIOUS"


def _closure_answers(world: World, rows: list[SingleJson]) -> SingleJson:
    """SecOps answers without an error, and what it answers does not say how the case was closed."""
    served = world._soar_job.get_case_closure_details
    answer = {"rows": rows}
    world._soar_job.get_case_closure_details = lambda case_ids: (
        served(case_ids) if answer["rows"] is None else answer["rows"]
    )
    return answer


_WITHOUT_A_REASON = pytest.mark.parametrize(
    "rows", [[], [{}], [{"reason": None, "rootCause": "", "comment": ""}], [{"reason": " ", "rootCause": "Other"}]]
)


@_WITHOUT_A_REASON
def test_a_close_waits_for_a_reason_secops_shows_a_moment_later(world: World, rows: list[SingleJson]) -> None:
    """Resolved at once, the incident would keep Suspicious and Vega would never get the analyst's reasoning."""
    incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
    world.secops.analyst_close(case, "NotMalicious", "Legit action", "Confirmed with the user.")
    answer = _closure_answers(world, rows)
    world.cycle(1, connector=False)
    assert incident.user_status == "OPEN"
    answer["rows"] = None
    world.cycle(5, connector=False)
    assert incident.user_status == "RESOLVED"
    assert world.vega.verdicts_received == [
        {
            "value": "BENIGN",
            "reasoning": "Closed in Google SecOps as Not malicious (Legit action): Confirmed with the user.",
        }
    ]
    assert len([row for row in incident.comments if "Closed in Google SecOps" in row["text"]]) == 1


def test_a_close_that_keeps_suspicious_still_teaches_vega_when_its_reason_shows_a_moment_later(world: World) -> None:
    incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
    world.secops.analyst_close(case, "Malicious", "Phishing", "Credentials reset")
    answer = _closure_answers(world, [])
    world.cycle(1, connector=False)
    answer["rows"] = None
    world.cycle(5, connector=False)
    assert incident.verdict == "SUSPICIOUS"
    assert world.vega.verdicts_received == [
        {"value": "SUSPICIOUS", "reasoning": "Closed in Google SecOps as Malicious (Phishing): Credentials reset"}
    ]


@_WITHOUT_A_REASON
def test_a_close_whose_reason_shows_after_the_incident_was_resolved_still_sets_the_verdict(
    world: World, rows: list[SingleJson]
) -> None:
    incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
    world.secops.analyst_close(case, "NotMalicious", "Legit action", "Confirmed with the user.")
    answer = _closure_answers(world, rows)
    world.cycle(10, connector=False)
    assert incident.user_status == "RESOLVED"
    assert world.vega.verdicts_received == []
    answer["rows"] = None
    world.cycle(35, connector=False)
    assert incident.analyst_verdict == "BENIGN"
    assert len(world.vega.verdicts_received) == 1


def test_a_case_closed_without_any_reason_resolves_its_incident_once_and_is_then_left_alone(world: World) -> None:
    incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
    world.secops.analyst_close(case, "Malicious")
    _closure_answers(world, [])
    _runs_45_minutes_apart(world, 16)
    comments = len(incident.comments)
    world.logger.lines.clear()
    _runs_45_minutes_apart(world, 6)
    assert incident.user_status == "RESOLVED"
    assert incident.verdict == "SUSPICIOUS"
    assert len(incident.comments) == comments
    assert not world.logger.messages("warn") and not world.logger.messages("error")


def test_a_closing_comment_secops_could_not_show_at_first_becomes_the_reasoning(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
    world.secops.analyst_close(case, "NotMalicious", "Legit action", "Confirmed with the user.")
    _closure_answers(world, [{"reason": "NotMalicious", "rootCause": "Legit action"}])
    served = world.secops.read_closing_comment
    outage = {"on": True}

    def read_closing_comment(soar: object, case_id: int) -> str | None:
        if outage["on"]:
            raise RuntimeError("502 Server Error: Bad Gateway")
        return served(soar, case_id)

    monkeypatch.setattr(job_step_modules["two_way"], "read_closing_comment", read_closing_comment)
    world.cycle(1, connector=False)
    assert incident.user_status == "OPEN"
    outage["on"] = False
    world.cycle(5, connector=False)
    assert incident.user_status == "RESOLVED"
    assert world.vega.verdicts_received[0]["reasoning"].endswith("Confirmed with the user.")


@pytest.mark.parametrize(
    ("before", "reason", "after"), [("SUSPICIOUS", "NotMalicious", "BENIGN"), ("MALICIOUS", "Malicious", "MALICIOUS")]
)
def test_a_closing_comment_secops_shows_only_after_the_incident_was_resolved_still_reaches_vega_once(
    world: World, monkeypatch: pytest.MonkeyPatch, before: str, reason: str, after: str
) -> None:
    incident, case = _one_case(world, ai_verdict=before)
    world.secops.analyst_close(case, reason, "Other", "Confirmed with the user.")
    _closure_answers(world, [{"reason": reason, "rootCause": "Other"}])
    served = world.secops.read_closing_comment
    outage = {"on": True}

    def read_closing_comment(soar: object, case_id: int) -> str:
        if outage["on"]:
            raise ValueError("unexpected answer to the closing comment")
        return served(soar, case_id)

    monkeypatch.setattr(job_step_modules["two_way"], "read_closing_comment", read_closing_comment)
    world.cycle(10, connector=False)
    assert incident.user_status == "RESOLVED"
    assert not any("Confirmed with the user." in row["text"] for row in incident.comments)
    outage["on"] = False
    _runs_45_minutes_apart(world, 6)
    assert len([row for row in incident.comments if "Confirmed with the user." in row["text"]]) == 1
    assert (incident.analyst_verdict or incident.verdict) == after
    comments = len(incident.comments)
    _runs_45_minutes_apart(world, 4)
    assert len(incident.comments) == comments


def test_a_closing_comment_that_stays_unreadable_is_named_in_the_log_and_then_left_alone(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
    world.secops.analyst_close(case, "NotMalicious", "Legit action", "Confirmed with the user.")
    _closure_answers(world, [{"reason": "NotMalicious", "rootCause": "Legit action"}])

    def unreadable(soar: object, case_id: int) -> Never:
        raise ValueError("unexpected answer to the closing comment")

    monkeypatch.setattr(job_step_modules["two_way"], "read_closing_comment", unreadable)
    _runs_45_minutes_apart(world, 20)
    assert incident.user_status == "RESOLVED"
    assert [line for line in world.logger.messages("warn") if "it is on the wall of the case" in line]
    world.logger.lines.clear()
    _runs_45_minutes_apart(world, 6)
    assert not world.logger.messages("warn") and not world.logger.messages("error")


def test_a_closing_comment_secops_never_shows_does_not_hold_the_resolution_back(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
    world.secops.analyst_close(case, "NotMalicious", "Legit action", "Confirmed with the user.")
    _closure_answers(world, [{"reason": "NotMalicious", "rootCause": "Legit action"}])

    def unreadable(soar: object, case_id: int) -> Never:
        raise RuntimeError("502 Server Error: Bad Gateway")

    monkeypatch.setattr(job_step_modules["two_way"], "read_closing_comment", unreadable)
    world.cycle(10, connector=False)
    assert incident.user_status == "RESOLVED"
    assert world.vega.verdicts_received == [{"value": "BENIGN"}]


def test_an_assignment_vega_refused_once_is_sent_again_when_the_case_changes(world: World) -> None:
    incident, case = _one_case(world)
    world.vega.refused_incident_ids.add(incident.id)
    world.secops.analyst_assign(case, "u-dana")
    world.cycle(2)
    world.vega.refused_incident_ids.clear()
    world.secops.analyst_comment(case, "nudge")
    world.cycle(5)
    assert incident.assignees == ["dana@example.com"]


def test_a_case_closed_before_the_first_sync_stays_closed(world: World) -> None:
    """A playbook or a fast analyst closes the new case before the job first sees it."""
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.run_connector()
    case = world.secops.case_of(incident.id)
    world.secops.analyst_close(case, "NotMalicious")
    world.cycle(5)
    assert case.status == CLOSED
    assert incident.user_status == "RESOLVED"


def test_a_priority_set_before_the_first_sync_is_kept(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=2, severity="HIGH")
    world.run_connector()
    case = world.secops.case_of(incident.id)
    world.secops.analyst_assign(case, "u-omar")
    world.cycle(5)
    assert case.priority == 100


def test_changes_made_during_an_outage_longer_than_max_hours_backwards_are_synced(world: World) -> None:
    incident, case = _one_case(world)
    world.vega.outage = True
    world.secops.analyst_close(case, "Malicious")
    for _ in range(30):
        world.run_job()
        world.wait(3600)
    world.vega.outage = False
    world.cycle(5)
    assert incident.user_status == "RESOLVED"


def test_a_second_comment_with_the_same_words_is_copied(world: World) -> None:
    incident, case = _one_case(world)
    world.secops.analyst_comment(case, "Still investigating")
    world.settle()
    world.wait(3600)
    world.vega.add_comment(incident, "Still investigating", author="Omar Haddad")
    world.cycle(15)
    assert any("Omar Haddad" in text for text in world.secops.comment_texts(case))


def test_a_vega_comment_that_mentions_the_secops_marker_is_copied(world: World) -> None:
    incident, case = _one_case(world)
    world.vega.add_comment(incident, "See the [SecOps] case for the timeline")
    world.cycle(15)
    assert any("timeline" in text for text in world.secops.comment_texts(case))


def test_unassigning_in_vega_returns_the_case_to_its_role_and_writes_nothing_back(world: World) -> None:
    """A SecOps case always has an owner: with no assignee left in Vega it goes back to the role it came from."""
    incident, case = _one_case(world, assignees=["dana@example.com"])
    assert case.assignee == "u-dana"
    world.vega.edit(incident, assignees=[])
    world.cycle(6)
    assert case.assignee == "@Tier1"
    assert incident.assignees == []


def test_a_case_secops_could_not_serve_once_is_read_again(world: World) -> None:
    """A failed case read is filed under 'not a Vega case' and the SecOps watermark moves past it."""
    incident, case = _one_case(world)
    world.secops.analyst_close(case, "Malicious")
    world.secops.failing.add("get_case")
    world.cycle(1)
    world.secops.failing.clear()
    world.cycle(10)
    assert incident.user_status == "RESOLVED"


def test_a_vega_feed_that_cannot_be_followed_does_not_keep_secops_changes_from_vega(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    incident, case = _one_case(world)
    repeated = [{"id": incident.id, "lastUpdated": "2020-01-01T00:00:00Z"}] * 100
    monkeypatch.setattr(manager_module.VegaManager, "get_incident_changes", lambda *_args, **_kwargs: repeated)
    world.secops.analyst_assign(case, "u-dana")
    world.cycle(2, connector=False)
    assert incident.assignees == ["dana@example.com"]
    assert any("Later Vega changes are not read" in line for line in world.logger.messages("error"))
    assert not world.job_failures
