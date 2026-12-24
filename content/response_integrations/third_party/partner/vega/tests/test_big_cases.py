from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from vega.tests.sim.world import World

MERGE = "merge_vega_incidents"
FIRST_PAGE = 50
ORPHAN_NOTE_MINUTES = 30

BEYOND_THE_FIRST_PAGE = "every alert of the merged case lies beyond the first 50"
ACROSS_THE_FIRST_PAGE = "the first 50 alerts end in the middle of the merged case"
SHAPES = pytest.mark.parametrize("shape", [BEYOND_THE_FIRST_PAGE, ACROSS_THE_FIRST_PAGE])
SWITCH = pytest.mark.parametrize("merge_in_vega", [False, True], ids=["switch off", "switch on"])


def _merge_calls(world: World) -> list[int]:
    return [1 for _at, operation in world.vega.calls if operation == "mergeIncidents"]


def _separate_notes(world: World, case: object) -> list[str]:
    return [text for text in world.secops.comment_texts(case) if "separate incidents" in text]


def _merged_into_notes(incident: object, case: object) -> list[str]:
    return [row["text"] for row in incident.comments if f"was merged into case {case.id}" in row["text"]]


def _orphan_notes(incident: object, lost_case_id: int) -> list[str]:
    words = f"(case {lost_case_id}) was merged into another case"
    return [row["text"] for row in incident.comments if words in row["text"]]


def _merged_into_a_big_case(world: World, shape: str) -> tuple[object, object, object, int]:
    if shape == BEYOND_THE_FIRST_PAGE:
        world.secops.max_alerts_per_case = 90
        world.connector_params["max_alerts_in_case"] = "60"
        kept_signals, lost_signals = 55, 2
    else:
        world.connector_params["max_alerts_in_case"] = "29"
        kept_signals, lost_signals = 29, 24
    kept = world.vega.add_incident("Okta takeover", signals=kept_signals)
    world.wait(1)
    lost = world.vega.add_incident("Mailbox rule", signals=lost_signals)
    world.settle()
    big, small = world.secops.case_of(kept.id), world.secops.case_of(lost.id)
    assert (len(big.alerts), len(small.alerts)) == (kept_signals, lost_signals)
    assert (len(big.alerts) >= FIRST_PAGE) == (shape == BEYOND_THE_FIRST_PAGE)
    lost_case_id = small.id
    world.secops.analyst_merge(big, small)
    assert len(big.alerts) == kept_signals + lost_signals > FIRST_PAGE
    world.cycle(10)
    return kept, lost, big, lost_case_id


def _the_incident_changes_in_vega_and_the_orphan_note_falls_due(world: World, incident: object) -> None:
    world.vega.edit(incident, severity="LOW")
    world.cycle(ORPHAN_NOTE_MINUTES + 15)


@SHAPES
def test_a_case_merged_into_a_case_of_more_than_50_alerts_is_recognised_where_the_alert_list_is_paged(
    world: World, shape: str
) -> None:
    assert world.secops.alerts_paged
    kept, lost, big, lost_case_id = _merged_into_a_big_case(world, shape)
    _the_incident_changes_in_vega_and_the_orphan_note_falls_due(world, lost)
    assert not _merge_calls(world)
    assert (kept.user_status, lost.user_status) == ("OPEN", "OPEN")
    notes = _separate_notes(world, big)
    assert len(notes) == 1
    assert notes[0].startswith(f"[Vega] This case now also holds the alerts of {lost.display_id}")
    assert f"merge {lost.display_id} into {kept.display_id} in Vega" in notes[0]
    told = _merged_into_notes(lost, big)
    assert len(told) == 1 and told[0].startswith("[SecOps] ") and kept.display_id in told[0]
    assert not _orphan_notes(lost, lost_case_id)
    assert not world.job_failures


@SHAPES
def test_with_the_switch_on_its_incident_is_merged_in_vega_where_the_alert_list_is_paged(
    world: World, shape: str
) -> None:
    world.job_params[MERGE] = True
    kept, lost, big, lost_case_id = _merged_into_a_big_case(world, shape)
    _the_incident_changes_in_vega_and_the_orphan_note_falls_due(world, lost)
    assert len(_merge_calls(world)) == 1
    assert (kept.user_status, lost.user_status) == ("OPEN", "MERGED")
    assert not _separate_notes(world, big)
    assert not _orphan_notes(lost, lost_case_id)
    assert not world.job_failures


@SHAPES
@SWITCH
def test_where_the_alert_list_ends_at_50_the_job_claims_no_merge_it_cannot_see(
    world: World, shape: str, merge_in_vega: bool
) -> None:
    world.secops.alerts_paged = False
    world.secops.merged_cases_readable, world.secops.merges_recorded = True, False
    world.job_params[MERGE] = merge_in_vega
    kept, lost, big, lost_case_id = _merged_into_a_big_case(world, shape)
    _the_incident_changes_in_vega_and_the_orphan_note_falls_due(world, lost)
    assert not _merge_calls(world)
    assert (kept.user_status, lost.user_status) == ("OPEN", "OPEN")
    assert not _separate_notes(world, big)
    assert not _merged_into_notes(lost, big)
    assert not world.job_failures


@pytest.mark.parametrize(
    "shape",
    [
        BEYOND_THE_FIRST_PAGE,
        pytest.param(
            ACROSS_THE_FIRST_PAGE,
            marks=pytest.mark.xfail(
                strict=True,
                reason="Where the alert list ends at 50 and some alerts of the merged case are among those 50, the "
                "job counts fewer of them than the case had, so the merge is not recognised, and it records the "
                "incident as a guest of the surviving case, so the orphan note is skipped: the incident is never told.",
            ),
        ),
    ],
)
def test_where_the_alert_list_ends_at_50_the_incident_is_told_once_by_the_orphan_note_after_its_next_change_in_vega(
    world: World, shape: str
) -> None:
    world.secops.alerts_paged = False
    world.secops.merged_cases_readable, world.secops.merges_recorded = True, False
    kept, lost, big, lost_case_id = _merged_into_a_big_case(world, shape)
    _the_incident_changes_in_vega_and_the_orphan_note_falls_due(world, lost)
    told = _orphan_notes(lost, lost_case_id)
    assert len(told) == 1 and told[0].startswith("[SecOps] ")
    assert "no longer kept in step with Google SecOps" in told[0]
