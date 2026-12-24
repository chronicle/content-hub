"""Merges in both directions: one live incident is always one open case."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from vega.tests.sim.secops import MERGED

if TYPE_CHECKING:
    from vega.tests.sim.world import World

MERGE = "merge_vega_incidents"


def _merge_calls(world: World) -> list[int]:
    return [1 for _at, operation in world.vega.calls if operation == "mergeIncidents"]


def _two_cases(world: World) -> tuple[object, object, object, object]:
    first = world.vega.add_incident("Okta takeover", signals=3)
    world.wait(1)
    second = world.vega.add_incident("Mailbox rule", signals=2)
    world.settle()
    return first, second, world.secops.case_of(first.id), world.secops.case_of(second.id)


def _signal_ids(case: object) -> list[str]:
    return sorted(alert.ticket_id.rsplit(":", 1)[1] for alert in case.alerts if ":signal:" in alert.ticket_id)


class TestMergeInVega:
    def test_merging_into_an_existing_incident_merges_the_two_cases(self, world: World) -> None:
        source, target, source_case, target_case = _two_cases(world)
        world.vega.merge([source], target)
        world.settle()
        live = world.secops.live_cases()
        assert len(live) == 1
        case = live[0]
        # The case of the incident that lives on in Vega is the one that lives on in SecOps.
        assert case.id == target_case.id
        assert case.name == "[Malicious] Mailbox rule"
        assert _signal_ids(case) == sorted(
            source.signal_ids + [item for item in target.signal_ids if item not in source.signal_ids]
        )
        assert len(_signal_ids(case)) == len(set(_signal_ids(case))) == 5
        assert len(case.alerts) == 5
        assert target.user_status == "OPEN" and source.user_status == "MERGED"

    def test_the_merged_case_keeps_syncing_with_the_surviving_incident(self, world: World) -> None:
        source, target, _source_case, _target_case = _two_cases(world)
        world.vega.merge([source], target)
        world.settle()
        case = world.secops.live_cases()[0]
        world.vega.edit(target, severity="LOW")
        late = world.vega.attach_signal(target)
        world.settle()
        assert case.priority == 80
        assert late.id in _signal_ids(case)
        assert len(world.secops.live_cases()) == 1
        world.secops.analyst_close(case, "Malicious")
        world.settle()
        assert target.user_status == "RESOLVED"
        assert source.user_status == "MERGED"

    def test_merging_into_a_new_incident_leaves_one_case_named_after_it(self, world: World) -> None:
        first, second, first_case, second_case = _two_cases(world)
        merged = world.vega.merge([first, second], name="Okta takeover with mailbox rule")
        world.cycle(2)
        world.vega.complete_investigation(merged, ai_verdict="MALICIOUS", summary="One actor.", findings=["Same IP"])
        world.settle()
        live = world.secops.live_cases()
        assert len(live) == 1
        case = live[0]
        assert case.name == "[Malicious] Okta takeover with mailbox rule"
        assert len(_signal_ids(case)) == len(set(_signal_ids(case))) == 5
        assert case.description.splitlines()[0] == "One actor."
        late = world.vega.attach_signal(merged)
        world.settle()
        assert len(world.secops.live_cases()) == 1
        assert late.id in _signal_ids(case)
        # The signals of the two incidents and the late one, each once, and no alert that is not a signal.
        assert len(case.alerts) == 6 and all(":signal:" in alert.ticket_id for alert in case.alerts)
        assert not world.secops.duplicate_ticket_ids()

    def test_a_merged_source_whose_target_has_no_case_yet_keeps_its_case_and_follows_the_target(
        self, world: World
    ) -> None:
        source = world.vega.add_incident("Okta takeover", signals=2)
        world.settle()
        target = world.vega.add_incident("Benign looking", signals=1, ai_verdict="BENIGN")
        world.vega.merge([source], target)
        world.settle()
        live = world.secops.live_cases()
        assert len(live) == 1
        assert live[0].name == "[Benign] Benign looking"
        assert live[0].is_open

    def test_comments_carried_over_by_a_vega_merge_are_not_copied_back_as_new(self, world: World) -> None:
        source, target, source_case, _target_case = _two_cases(world)
        world.secops.analyst_comment(source_case, "Blocked the IP")
        world.settle()
        world.vega.merge([source], target)
        world.cycle(6)
        case = world.secops.live_cases()[0]
        assert world.secops.comment_texts(case).count("Blocked the IP") == 1
        assert not [text for text in world.secops.comment_texts(case) if "[SecOps]" in text]

    def test_a_vega_stack_without_merge_fields_still_syncs(self, world: World) -> None:
        world.vega.relations_supported = False
        incident = world.vega.add_incident("Account takeover", signals=2)
        world.settle()
        world.vega.edit(incident, severity="CRITICAL")
        world.settle()
        assert world.secops.case_of(incident.id).priority == 100
        assert not world.logger.messages("error")

    def test_without_the_case_merge_api_both_cases_stay_and_the_job_says_so(self, world: World) -> None:
        world.secops.merge_api_available = False
        source, target, _source_case, _target_case = _two_cases(world)
        world.vega.merge([source], target)
        world.settle()
        assert len(world.secops.live_cases()) == 2
        assert any("Merge them by hand" in line for line in world.logger.messages("warn"))
        assert not world.logger.messages("error")


class TestMergeInSecOps:
    """With Merge Vega Incidents on, a case merge in SecOps merges the incidents in Vega."""

    @pytest.fixture(autouse=True)
    def _switch_on(self, world: World) -> None:
        world.job_params[MERGE] = True

    def test_merging_two_cases_merges_their_incidents_in_vega(self, world: World) -> None:
        first, second, first_case, second_case = _two_cases(world)
        world.secops.analyst_merge(first_case, second_case)
        world.settle()
        assert second.user_status == "MERGED"
        assert first.user_status == "OPEN"
        assert sorted(first.signal_ids) == sorted(set(first.signal_ids))
        assert set(second.signal_ids) <= set(first.signal_ids)
        assert second_case.status == MERGED
        assert len(world.secops.live_cases()) == 1
        assert len(_merge_calls(world)) == 1
        # Nothing stayed separate, so nobody is told to merge anything by hand.
        assert not [text for text in world.secops.comment_texts(first_case) if "separate incidents" in text]

    def test_the_merge_is_not_repeated_and_creates_no_duplicate_alerts(self, world: World) -> None:
        first, second, first_case, second_case = _two_cases(world)
        world.secops.analyst_merge(first_case, second_case)
        world.cycle(10)
        assert len(_merge_calls(world)) == 1
        assert len(_signal_ids(first_case)) == 5 and len(first_case.alerts) == 5
        assert not world.secops.duplicate_ticket_ids()

    def test_a_merge_vega_refuses_is_tried_once_and_both_sides_are_told(self, world: World) -> None:
        first, second, first_case, second_case = _two_cases(world)
        world.vega.failing_operations["mergeIncidents"] = "incidents belong to different scopes"
        world.secops.analyst_merge(first_case, second_case)
        world.cycle(10)
        assert len(_merge_calls(world)) == 1
        assert any("Vega refused the merge" in line for line in world.logger.messages("warn"))
        assert first_case.is_open and (first.user_status, second.user_status) == ("OPEN", "OPEN")
        notes = [text for text in world.secops.comment_texts(first_case) if "separate incidents" in text]
        assert len(notes) == 1 and second.display_id in notes[0] and first.display_id in notes[0]
        told = [row["text"] for row in second.comments if f"merged into case {first_case.id}" in row["text"]]
        assert len(told) == 1 and told[0].startswith("[SecOps] ")

    def test_an_outage_during_the_merge_is_retried_and_merges_once(self, world: World) -> None:
        first, second, first_case, second_case = _two_cases(world)
        world.secops.analyst_merge(first_case, second_case)
        world.vega.outage = True
        world.cycle(5)
        assert not _merge_calls(world) and second.user_status == "OPEN"
        world.vega.outage = False
        world.cycle(40)
        assert len(_merge_calls(world)) == 1
        assert (first.user_status, second.user_status) == ("OPEN", "MERGED")
        assert not [text for text in world.secops.comment_texts(first_case) if "separate incidents" in text]

    def test_a_case_secops_no_longer_returns_is_no_proof_of_a_merge(self, world: World) -> None:
        """Only SecOps's own statement of a case merge is proof enough for a merge that cannot be undone."""
        world.secops.merged_cases_readable = False
        world.secops.merges_recorded = False
        first, second, first_case, second_case = _two_cases(world)
        world.secops.analyst_merge(first_case, second_case)
        world.cycle(10)
        assert not _merge_calls(world)
        assert (first.user_status, second.user_status) == ("OPEN", "OPEN")
        assert len([text for text in world.secops.comment_texts(first_case) if "separate incidents" in text]) == 1
        assert any("no proof of a case merge" in line for line in world.logger.messages("info"))


class TestMergeInSecOpsWithTheSwitchOff:
    """The default: a case merge in SecOps merges nothing in Vega, and both sides are told once."""

    def test_the_incidents_stay_separate_and_both_sides_are_told_once(self, world: World) -> None:
        first, second, first_case, second_case = _two_cases(world)
        world.secops.analyst_merge(first_case, second_case)
        world.cycle(10)
        assert not _merge_calls(world)
        assert (first.user_status, second.user_status) == ("OPEN", "OPEN")
        assert [case.id for case in world.secops.open_cases()] == [first_case.id]
        notes = [text for text in world.secops.comment_texts(first_case) if "separate incidents" in text]
        assert len(notes) == 1
        assert notes[0].startswith(f"[Vega] This case now also holds the alerts of {second.display_id}")
        assert f"merge {second.display_id} into {first.display_id} in Vega" in notes[0]
        assert f"/incidents/list/{second.id}" in notes[0]
        told = [
            row["text"] for row in second.comments if "Google SecOps case of this incident was merged" in row["text"]
        ]
        assert len(told) == 1 and f"case {first_case.id}" in told[0] and first.display_id in told[0]
        # The notes are the job's own words: neither is copied to the other side as an analyst's comment.
        assert not [row for row in first.comments if "separate incidents" in row["text"]]
        assert not world.job_failures

    def test_the_case_keeps_syncing_with_its_own_incident(self, world: World) -> None:
        first, second, first_case, second_case = _two_cases(world)
        world.secops.analyst_merge(first_case, second_case)
        world.cycle(6)
        world.vega.edit(first, severity="CRITICAL")
        world.settle()
        assert first_case.priority == 100
        world.secops.analyst_close(first_case, "Malicious")
        world.settle()
        assert (first.user_status, second.user_status) == ("RESOLVED", "OPEN")

    def test_merging_the_incidents_in_vega_by_hand_afterwards_changes_nothing_on_the_case(self, world: World) -> None:
        first, second, first_case, second_case = _two_cases(world)
        world.secops.analyst_merge(first_case, second_case)
        world.cycle(6)
        world.vega.merge([second], first)
        world.cycle(10)
        assert [case.id for case in world.secops.open_cases()] == [first_case.id]
        assert len(first_case.alerts) == len({alert.ticket_id for alert in first_case.alerts})
        assert len([text for text in world.secops.comment_texts(first_case) if "separate incidents" in text]) == 1
        assert not world.job_failures

    def test_turning_the_switch_on_later_does_not_merge_what_was_kept_separate(self, world: World) -> None:
        first, second, first_case, second_case = _two_cases(world)
        world.secops.analyst_merge(first_case, second_case)
        world.cycle(6)
        world.job_params[MERGE] = True
        world.vega.edit(first, severity="HIGH")
        world.secops.analyst_comment(first_case, "still looking")
        world.cycle(10)
        assert not _merge_calls(world)
        assert second.user_status == "OPEN"

    def test_a_note_that_could_not_be_posted_is_posted_later_and_only_once(self, world: World) -> None:
        first, second, first_case, second_case = _two_cases(world)
        world.secops.failing.add("add_comment")
        world.secops.analyst_merge(first_case, second_case)
        world.cycle(3)
        assert not [text for text in world.secops.comment_texts(first_case) if "separate incidents" in text]
        world.secops.failing.discard("add_comment")
        world.cycle(40)
        assert len([text for text in world.secops.comment_texts(first_case) if "separate incidents" in text]) == 1
        assert len([row for row in second.comments if "was merged into case" in row["text"]]) == 1


class TestDuplicateCases:
    def test_two_cases_for_one_incident_are_merged_into_the_older(self, world: World) -> None:
        # A platform where the connector cannot read how many alerts SecOps groups into one case.
        world.secops.settings_api = False
        world.connector_params["grouping_verified"] = "true"
        world.secops.max_alerts_per_case = 2
        incident = world.vega.add_incident("Account takeover", signals=5)
        world.run_connector()
        assert len(world.secops.cases_of(incident.id)) == 3
        world.settle()
        cases = world.secops.cases_of(incident.id)
        assert len(cases) == 1
        assert len(_signal_ids(cases[0])) == 5 and len(cases[0].alerts) == 5
