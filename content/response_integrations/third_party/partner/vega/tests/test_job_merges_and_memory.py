"""Merges, insights posted once, and what the job remembers about cases."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from vega.tests.sim.modules import constants
from vega.tests.sim.secops import CLOSED, MERGED

if TYPE_CHECKING:
    import pytest
    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World

JOB_ID = "Vega - Sync Cases_job-1"


def _index(world: World) -> SingleJson:
    return json.loads(world.secops.job_context[(JOB_ID, constants.JOB_INDEX_CONTEXT_KEY)])


def _one_case(world: World, **fields: object) -> tuple[object, object]:
    incident = world.vega.add_incident("Account takeover", signals=2, **fields)
    world.settle()
    return incident, world.secops.case_of(incident.id)


def _two_cases(world: World) -> tuple[object, object, object, object]:
    first = world.vega.add_incident("Okta takeover", signals=3)
    world.wait(1)
    second = world.vega.add_incident("Mailbox rule", signals=2)
    world.settle()
    return first, second, world.secops.case_of(first.id), world.secops.case_of(second.id)


# ---------------------------------------------------------------- insight


def test_a_sync_that_fails_after_the_insight_does_not_post_the_insight_again(world: World) -> None:
    """The insight is posted before the comments are read; state is saved only at the end of _sync_case."""
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.secops.failing.add("fetch_comments")
    world.cycle(10)
    case = world.secops.case_of(incident.id)
    assert len(case.insights) <= 1, f"{len(case.insights)} insights after 10 runs"


def test_a_run_that_stops_for_the_rate_limit_mid_case_does_not_post_the_insight_twice(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """VegaRateLimitException from a Vega write leaves _sync_case before the state is saved."""
    incident, case = _one_case(world)
    assert len(case.insights) == 1
    world.vega.complete_investigation(incident, ai_verdict="SUSPICIOUS", summary="A new conclusion.", findings=["New"])
    world.secops.analyst_comment(case, "please check")
    real = world.vega._updateIncidents
    from vega.tests.sim.vega import _error

    def throttled(query: str, variables: SingleJson) -> SingleJson:
        return _error(
            "Rate limit exceeded", code="TooManyRequests", error_code_name="REQUEST_RATE_LIMITED", retryAfter=600
        )

    monkeypatch.setattr(world.vega, "_updateIncidents", throttled)
    world.cycle(3)
    monkeypatch.setattr(world.vega, "_updateIncidents", real)
    world.settle()
    updated = [row for row in case.insights if "(was Malicious)" in row["title"]]
    assert len(updated) == 1, f"{len(updated)} copies of the updated insight"


def test_merged_cases_show_each_conclusion_once(world: World) -> None:
    source, target, source_case, target_case = _two_cases(world)
    world.vega.merge([source], target)
    world.settle()
    case = world.secops.live_cases()[0]
    contents = [row["content"] for row in case.insights]
    assert len(contents) == len(set(contents)), f"{len(contents)} insights, {len(set(contents))} distinct"


# ---------------------------------------------------------------- merges


def test_the_absorbed_case_of_a_vega_merge_leaves_the_job_memory(world: World) -> None:
    source, target, source_case, target_case = _two_cases(world)
    world.vega.merge([source], target)
    world.cycle(10)
    index = _index(world)
    merged = [case_id for case_id in index["cases"] if world.secops.cases[int(case_id)].status == MERGED]
    assert not merged, f"merged-away case(s) still tracked as open: {merged}, pending={index['pending']}"


def test_the_absorbed_case_of_an_analyst_merge_leaves_the_job_memory(world: World) -> None:
    first, second, first_case, second_case = _two_cases(world)
    world.secops.analyst_merge(first_case, second_case)
    world.cycle(10)
    index = _index(world)
    assert str(second_case.id) not in index["cases"], index["cases"].get(str(second_case.id))
    assert str(second_case.id) not in index["pending"], index["pending"]


def test_merged_away_cases_do_not_starve_the_queue(world: World) -> None:
    """Every merged-away case stays first in the pending queue for ever; fifty of them fill every run."""
    pairs = []
    for index in range(constants.CASES_SYNC_LIMIT + 2):
        first = world.vega.add_incident(f"First {index}", signals=1)
        second = world.vega.add_incident(f"Second {index}", signals=1)
        pairs.append((first, second))
    world.cycle(12)
    for first, second in pairs:
        world.secops.analyst_merge(world.secops.case_of(first.id), world.secops.case_of(second.id))
    world.cycle(30)
    victim = world.vega.add_incident("Later incident", signals=1)
    world.cycle(6)
    case = world.secops.case_of(victim.id)
    world.vega.edit(victim, severity="CRITICAL")
    world.cycle(15)
    assert case.priority == 100, f"pending={len(_index(world)['pending'])}"


def test_reopening_a_merged_incident_in_vega_is_not_undone_by_the_job(world: World) -> None:
    source, target, source_case, target_case = _two_cases(world)
    world.vega.merge([source], target)
    world.settle()
    world.vega.reopen(source)
    world.cycle(3)
    # Any later sync of the surviving case (here: an analyst comment) finds two open incidents on it.
    world.secops.analyst_comment(world.secops.live_cases()[0], "still looking")
    world.cycle(4)
    merges = [1 for _at, operation in world.vega.calls if operation == "mergeIncidents"]
    assert source.user_status == "OPEN" and not merges, f"job called mergeIncidents {len(merges)} time(s)"


def test_moving_one_alert_to_another_case_does_not_merge_the_incidents_in_vega(world: World) -> None:
    """Any case that holds alerts of two open incidents is read as 'the analyst merged two cases'."""
    first, second, first_case, second_case = _two_cases(world)
    moved = second_case.alerts.pop()
    moved.case_id = first_case.id
    first_case.alerts.append(moved)
    world.secops._touch(first_case)
    world.secops._touch(second_case)
    world.cycle(6)
    assert second.user_status == "OPEN", "the job merged the second incident into the first in Vega"


def test_a_merge_target_vega_does_not_show_yet_does_not_close_the_case(world: World) -> None:
    """A merge into a new incident: the target is hidden while Vega names it."""
    first, second, first_case, second_case = _two_cases(world)
    merged = world.vega.merge([first, second], name="Okta takeover with mailbox rule")
    merged.visible = False
    world.cycle(2)
    closed_early = [case.id for case in (first_case, second_case) if case.status == CLOSED]
    merged.visible = True
    world.vega.complete_investigation(merged, ai_verdict="MALICIOUS", summary="One actor.", findings=["Same IP"])
    world.cycle(10)
    live_open = world.secops.open_cases()
    assert merged.user_status == "OPEN"
    assert len(live_open) == 1, (
        f"the merged incident is open in Vega; open cases: {[case.id for case in live_open]}; "
        f"closed as 'Resolved in Vega' while the target was hidden: {closed_early}"
    )


def test_comments_of_an_absorbed_case_are_not_posted_to_vega_a_second_time(world: World) -> None:
    """The younger incident's case is absorbed; its analyst comment is already on the target as 'From INC-…'."""
    older = world.vega.add_incident("Okta takeover", signals=2)
    world.settle()
    younger = world.vega.add_incident("Mailbox rule", signals=2)
    world.settle()
    world.secops.analyst_comment(world.secops.case_of(younger.id), "Blocked the IP")
    world.settle()
    world.vega.merge([younger], older)
    world.cycle(8)
    copies = [row["text"] for row in older.comments if "Blocked the IP" in row["text"]]
    assert len(copies) == 1, copies


def test_vega_comments_carried_by_a_merge_are_not_duplicated_on_the_case(world: World) -> None:
    source, target, source_case, target_case = _two_cases(world)
    world.vega.add_comment(source, "Checked the sign-in logs")
    world.cycle(15)
    assert any("Checked the sign-in logs" in text for text in world.secops.comment_texts(source_case))
    world.vega.merge([source], target)
    world.cycle(15)
    case = world.secops.live_cases()[0]
    copies = [text for text in world.secops.comment_texts(case) if "Checked the sign-in logs" in text]
    assert len(copies) == 1, copies
