"""Two-way sync: a change travels from the side that made it, and nothing else is overwritten."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
import requests

from vega.tests.sim.modules import patch_job
from vega.tests.sim.secops import CLOSED, OPEN

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World

STATUS = "sync_status_both_ways"


def _one_case(world: World, **fields: object) -> tuple[object, object]:
    incident = world.vega.add_incident("Account takeover", signals=2, **fields)
    world.settle()
    return incident, world.secops.case_of(incident.id)


class TestPriority:
    """The case priority is Vega's verdict and severity, until someone in SecOps decides otherwise."""

    @pytest.mark.parametrize(
        ("verdict", "severity", "priority"),
        [
            ("MALICIOUS", "CRITICAL", 100),
            ("MALICIOUS", "HIGH", 100),
            ("MALICIOUS", "MEDIUM", 80),
            ("MALICIOUS", "LOW", 80),
            ("SUSPICIOUS", "CRITICAL", 80),
            ("SUSPICIOUS", "HIGH", 80),
            ("SUSPICIOUS", "MEDIUM", 60),
            ("SUSPICIOUS", "LOW", 60),
            ("INCONCLUSIVE", "CRITICAL", 60),
            ("INCONCLUSIVE", "LOW", 60),
            ("BENIGN", "CRITICAL", -1),
            ("BENIGN", "LOW", -1),
            ("NA", "CRITICAL", 100),
            ("NA", "HIGH", 80),
            ("NA", "MEDIUM", 60),
            ("NA", "LOW", 40),
        ],
    )
    def test_a_new_case_has_vegas_priority_before_the_job_has_run(
        self, world: World, verdict: str, severity: str, priority: int
    ) -> None:
        world.connector_params["incident_verdicts"] = ""
        incident = world.vega.add_incident(
            "Account takeover", signals=2, severity=severity, ai_verdict=verdict, signal_fields={"severity": "LOW"}
        )
        world.run_connector()
        case = world.secops.case_of(incident.id)
        assert case.priority == priority
        assert {alert.priority for alert in case.alerts} == {priority}
        assert {alert.extensions["vega_signal_severity"] for alert in case.alerts} == {"LOW"}
        world.settle()
        assert case.priority == priority
        assert "change_priority" not in world.secops.calls

    def test_a_new_verdict_moves_the_priority(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        assert case.priority == 80
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.settle()
        assert case.priority == 100
        world.vega.edit(incident, ai_verdict="BENIGN")
        world.settle()
        assert case.priority == -1
        assert incident.severity == "HIGH"

    def test_a_new_severity_moves_the_priority(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="LOW")
        assert case.priority == 60
        world.vega.edit(incident, severity="CRITICAL")
        world.settle()
        assert case.priority == 80

    def test_a_priority_an_analyst_sets_stays_and_changes_nothing_in_vega(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.secops.analyst_set_priority(case, 40)
        world.settle()
        assert case.priority == 40
        assert incident.severity == "HIGH" and incident.verdict == "SUSPICIOUS" and incident.analyst_verdict is None
        # Vega lowers its own priority, changes the summary, adds a signal: none of it touches the analyst's.
        world.vega.edit(incident, ai_verdict="INCONCLUSIVE", summary="Nothing conclusive.")
        world.vega.attach_signal(incident, severity="CRITICAL")
        world.settle()
        assert case.priority == 40
        assert case.name == "[Inconclusive] Account takeover" and "Vega Verdict: Inconclusive" in case.tags
        assert not [op for _at, op in world.vega.calls if op == "updateAlerts"]

    def test_a_priority_an_analyst_set_does_not_keep_the_case_down_when_vega_then_finds_it_malicious(
        self, world: World
    ) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.secops.analyst_set_priority(case, 40)
        world.settle()
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.settle()
        assert case.priority == 100
        assert any("priority raised to Critical" in line for line in world.logger.messages("info"))
        # The analyst, who now knows it is malicious, decides again: that stays.
        world.secops.analyst_set_priority(case, 60)
        world.settle()
        world.vega.edit(incident, severity="CRITICAL")
        world.settle()
        assert case.priority == 60 and incident.severity == "CRITICAL"

    def test_a_priority_an_analyst_raised_is_not_lowered_and_not_raised_again_by_a_lower_one_of_vega(
        self, world: World
    ) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="LOW")
        assert case.priority == 60
        world.secops.analyst_set_priority(case, 100)
        world.settle()
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.settle()
        assert case.priority == 100
        world.vega.edit(incident, ai_verdict="BENIGN")
        world.settle()
        assert case.priority == 100

    def test_a_priority_set_on_an_alert_as_google_recommends_stays_too(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="LOW")
        world.secops.analyst_set_alert_priority(case, case.alerts[0], 100)
        world.settle()
        assert case.priority == 100
        world.vega.edit(incident, ai_verdict="BENIGN")
        world.settle()
        assert case.priority == 100 and incident.severity == "LOW"

    def test_a_priority_a_playbook_sets_stays(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.secops.playbook_set_priority(case, 100)
        world.settle()
        world.vega.edit(incident, ai_verdict="INCONCLUSIVE")
        world.settle()
        assert case.priority == 100

    def test_a_priority_set_before_the_jobs_first_run_stays(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover", signals=1, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.run_connector()
        case = world.secops.case_of(incident.id)
        world.secops.analyst_set_priority(case, 100)
        world.settle()
        assert case.priority == 100

    def test_a_case_reopened_from_vega_gets_vegas_priority_back(self, world: World) -> None:
        """Seen on a real instance: SecOps gives a reopened case the priority of its highest alert."""
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.vega.edit(incident, ai_verdict="BENIGN")
        world.settle()
        world.vega.resolve(incident)
        world.settle()
        assert case.status == CLOSED
        world.vega.reopen(incident)
        world.cycle(2)
        assert case.status == OPEN and case.priority == -1
        assert max(alert.priority for alert in case.alerts) == 80

    def test_a_case_an_analyst_reopens_gets_vegas_priority_back(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.vega.edit(incident, ai_verdict="INCONCLUSIVE")
        world.settle()
        assert case.priority == 60
        world.secops.analyst_close(case, "Inconclusive", "No clear conclusion", "Closed for now")
        world.settle()
        world.secops.analyst_reopen(case)
        assert case.priority == 80
        world.cycle(3)
        assert incident.user_status == "OPEN"
        assert case.priority == 60

    def test_a_late_signal_carries_the_priority_the_incident_has_then(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.vega.edit(incident, ai_verdict="BENIGN")
        world.settle()
        world.vega.attach_signal(incident, severity="CRITICAL")
        world.run_connector()
        assert case.alerts[-1].priority == -1 and case.priority == -1
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.vega.attach_signal(incident, severity="LOW")
        world.run_connector()
        # SecOps raises a case to a higher alert that joins it: here that is Vega's own new priority.
        assert case.alerts[-1].priority == 100 and case.priority == 100
        world.settle()
        assert case.priority == 100

    def test_a_priority_set_on_a_case_that_is_then_merged_away_does_not_freeze_the_surviving_case(
        self, world: World
    ) -> None:
        """Seen on a real instance: SecOps moves the wall records of a merged case onto the surviving case."""
        first = world.vega.add_incident("Okta takeover", signals=2, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.wait(1)
        second = world.vega.add_incident("Mailbox rule", signals=1, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.settle()
        first_case, second_case = world.secops.case_of(first.id), world.secops.case_of(second.id)
        world.secops.analyst_set_priority(second_case, 40)
        world.settle()
        world.secops.analyst_merge(first_case, second_case)
        world.settle()
        assert first_case.priority == 80
        world.vega.edit(first, ai_verdict="MALICIOUS")
        world.settle()
        assert first_case.priority == 100

    def test_the_jobs_own_change_is_not_a_decision_when_it_could_not_be_read_back(
        self, world: World, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        reads = []
        real = world.secops.priority_changes

        def flaky(soar: object, case_id: int) -> list[SingleJson] | None:
            reads.append(case_id)
            if len(reads) == 2:
                raise RuntimeError("503 Service Unavailable")
            return real(soar, case_id)

        patch_job(monkeypatch, "priority_changes", flaky)
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.settle()
        assert case.priority == 100 and len(reads) >= 2
        world.vega.edit(incident, ai_verdict="BENIGN")
        world.settle()
        assert case.priority == -1

    def test_an_unrelated_secops_touch_changes_no_priority(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.secops.analyst_add_tag(case, "phishing-wave")
        world.vega.edit(incident, labels=["vip"])
        world.settle()
        assert case.priority == 80 and incident.severity == "HIGH"
        assert "change_priority" not in world.secops.calls

    def test_a_wall_that_cannot_be_read_delays_the_priority_and_loses_nothing(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.secops.failing.add("priority_changes")
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.cycle(2)
        assert case.priority == 80
        world.secops.failing.discard("priority_changes")
        world.cycle(8)
        assert case.priority == 100

    def test_a_failed_priority_write_is_tried_again(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.secops.failing.add("change_priority")
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.cycle(2)
        assert case.priority == 80
        world.secops.failing.discard("change_priority")
        world.cycle(8)
        assert case.priority == 100

    def test_on_a_platform_that_does_not_say_who_changed_a_priority_a_change_is_taken_for_a_decision(
        self, world: World
    ) -> None:
        world.secops.wall_readable = False
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.settle()
        assert case.priority == 100
        world.secops.analyst_set_priority(case, 40)
        world.settle()
        world.vega.edit(incident, ai_verdict="BENIGN")
        world.settle()
        assert case.priority == 40 and incident.severity == "HIGH"


class TestCustomFields:
    def test_the_job_creates_and_fills_the_vega_fields(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH", data_sources=["Okta", "CloudTrail"])
        assert set(world.secops.custom_field_definitions) == {
            "Vega Incident ID",
            "Vega Verdict",
            "Vega Severity",
            "Vega Data Sources",
            "Vega Created",
        }
        assert world.secops.custom_field(case, "Vega Incident ID") == incident.display_id
        assert world.secops.custom_field(case, "Vega Verdict") == "Suspicious"
        assert world.secops.custom_field(case, "Vega Severity") == "High"
        assert world.secops.custom_field(case, "Vega Data Sources") == "CloudTrail, Okta"
        assert world.secops.custom_field(case, "Vega Created") == str(incident.created_ms)

    def test_the_scope_field_appears_once_an_incident_outside_the_global_scope_does(self, world: World) -> None:
        incident, case = _one_case(world)
        assert "Vega Scope" not in world.secops.custom_field_definitions
        scoped = world.vega.add_incident("Plant floor", signals=1, scope="EMEA stores")
        world.cycle(3)
        assert "Vega Scope" in world.secops.custom_field_definitions
        assert world.secops.custom_field(world.secops.case_of(scoped.id), "Vega Scope") == "EMEA stores"
        # Cases that were open before the field existed get it as well.
        assert world.secops.custom_field(case, "Vega Scope") == "Global"

    def test_a_vega_stack_without_scopes_is_asked_again_without_them(self, world: World) -> None:
        world.vega.scope_supported = False
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        assert case.name == "[Suspicious] Account takeover"
        assert world.secops.custom_field(case, "Vega Verdict") == "Suspicious"
        assert not world.job_failures and not world.logger.messages("error")

    def test_the_fields_follow_vega_and_are_written_only_when_they_change(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        writes = world.secops.calls.count("set_custom_fields")
        world.vega.add_comment(incident, "Looking into it.")
        world.secops.analyst_add_tag(case, "phishing-wave")
        world.settle()
        assert world.secops.calls.count("set_custom_fields") == writes
        world.vega.edit(incident, ai_verdict="MALICIOUS", severity="CRITICAL")
        world.settle()
        assert world.secops.custom_field(case, "Vega Verdict") == "Malicious"
        assert world.secops.custom_field(case, "Vega Severity") == "Critical"
        assert world.secops.calls.count("set_custom_fields") == writes + 1

    def test_the_severity_field_keeps_vegas_severity_when_an_analyst_changes_the_priority(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS", severity="HIGH")
        world.secops.analyst_set_priority(case, 40)
        world.settle()
        assert world.secops.custom_field(case, "Vega Severity") == "High" and incident.severity == "HIGH"

    def test_an_incident_under_investigation_shows_that_in_the_verdict_field(self, world: World) -> None:
        incident = world.vega.add_incident("Slow", signals=1, investigation_status="INVESTIGATING", ai_verdict="NA")
        world.settle()
        case = world.secops.case_of(incident.id)
        assert world.secops.custom_field(case, "Vega Verdict") == "Investigating"
        world.vega.complete_investigation(incident, status="FAILED")
        world.settle()
        assert world.secops.custom_field(case, "Vega Verdict") == "No verdict"
        assert case.name == "[No verdict] Slow"

    def test_a_platform_without_custom_fields_gets_everything_else(self, world: World) -> None:
        world.secops.custom_field_definitions = None
        incident, case = _one_case(world)
        assert case.name == "[Malicious] Account takeover" and "Vega Verdict: Malicious" in case.tags
        assert "set_custom_fields" not in world.secops.calls
        assert not world.job_failures

    def test_fields_an_administrator_made_are_filled_when_the_job_may_not_create_settings(self, world: World) -> None:
        world.job_params["create_vega_settings"] = False
        world.secops.custom_field_definitions = {"Vega Verdict": {"id": 7, "options": []}}
        incident, case = _one_case(world)
        assert set(world.secops.custom_field_definitions) == {"Vega Verdict"}
        assert world.secops.custom_field(case, "Vega Verdict") == "Malicious"

    def test_a_field_an_administrator_deleted_is_not_created_again(self, world: World) -> None:
        incident, case = _one_case(world)
        del world.secops.custom_field_definitions["Vega Severity"]
        world.wait(2 * 3600)
        world.vega.edit(incident, ai_verdict="SUSPICIOUS")
        world.settle()
        assert "Vega Severity" not in world.secops.custom_field_definitions
        assert world.secops.custom_field(case, "Vega Verdict") == "Suspicious"

    def test_a_value_secops_refuses_is_not_sent_on_every_run_and_does_not_hold_up_the_other_fields(
        self, world: World, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A list field an administrator defined with other options: SecOps answers 400 to a value that is not one."""
        world.job_params["create_vega_settings"] = False
        world.secops.custom_field_definitions = {
            "Vega Verdict": {"id": 7, "options": ["True positive", "False positive"]},
            "Vega Incident ID": {"id": 8, "options": []},
        }
        real = world.secops.set_case_custom_fields

        def strict(soar: object, case_id: int, values: dict[object, object]) -> None:
            try:
                real(soar, case_id, values)
            except Exception as error:
                response = requests.Response()
                response.status_code = 400
                raise requests.HTTPError(str(error), response=response) from None

        patch_job(monkeypatch, "set_case_custom_fields", strict)
        incident, case = _one_case(world)
        assert world.secops.custom_field(case, "Vega Incident ID") == incident.display_id
        assert world.secops.custom_field(case, "Vega Verdict") is None
        writes = world.secops.calls.count("set_custom_fields")
        world.vega.add_comment(incident, "A note")
        world.secops.analyst_add_tag(case, "phishing-wave")
        world.cycle(10)
        assert world.secops.calls.count("set_custom_fields") == writes
        assert not world.job_failures and case.insights

    def test_a_refused_field_write_is_tried_again(self, world: World) -> None:
        incident, case = _one_case(world)
        world.secops.failing.add("set_custom_fields")
        world.vega.edit(incident, ai_verdict="SUSPICIOUS")
        world.cycle(2)
        assert world.secops.custom_field(case, "Vega Verdict") == "Malicious"
        world.secops.failing.discard("set_custom_fields")
        world.cycle(8)
        assert world.secops.custom_field(case, "Vega Verdict") == "Suspicious"


class TestSecOpsSettings:
    def test_the_job_creates_each_rule_once_and_leaves_what_an_administrator_removes_removed(
        self, world: World
    ) -> None:
        """A rule an administrator removes is their decision. The connector then sends nothing, and both logs
        say why."""
        world.secops.grouping_rule = world.secops.tag_rule = False
        world.run_job()
        assert world.secops.grouping_rule and world.secops.tag_rule
        assert any("Created the alert grouping rule for product Vega" in line for line in world.logger.messages("info"))
        world.secops.grouping_rule = world.secops.tag_rule = False
        world.wait(2 * 3600)
        world.run_job()
        assert not world.secops.grouping_rule and not world.secops.tag_rule
        warnings = world.logger.messages("warn")
        assert any("the job does not create it again" in line for line in warnings)
        assert any("SecOps has no tag rule for product Vega" in line for line in warnings)
        world.vega.add_incident("After the rule was removed", signals=2)
        assert world.run_connector() == []
        assert any(
            "Nothing is sent yet: SecOps has no alert grouping rule" in line for line in world.logger.messages("error")
        )

    def test_a_rule_an_administrator_set_to_group_vega_another_way_is_left_alone_and_the_connector_waits(
        self, world: World
    ) -> None:
        world.secops.grouping_by_source_id = False
        incident = world.vega.add_incident("Grouped another way", signals=3)
        world.cycle(3)
        assert not world.secops.grouping_by_source_id and "create_grouping_rule" not in world.secops.calls
        assert world.secops.cases_of(incident.id) == []
        assert any("does not group by Source Grouping Identifier" in line for line in world.logger.messages("error"))
        assert any("The job leaves the rule as it is" in line for line in world.logger.messages("warn"))
        world.secops.grouping_by_source_id = True
        world.cycle(3)
        assert len(world.secops.cases_of(incident.id)) == 1 and len(world.secops.case_of(incident.id).alerts) == 3

    def test_the_log_says_once_what_secops_does_with_a_signal_for_a_closed_case(self, world: World) -> None:
        world.cycle(3, connector=False)
        said = [
            line for line in world.logger.messages("info") if "SecOps opens a new case when a signal arrives" in line
        ]
        assert len(said) == 1
        world.secops.reopen_closed_on_grouping = True
        world.wait(3600)
        world.cycle(2, connector=False)
        assert any("SecOps reopens a closed case" in line for line in world.logger.messages("info"))

    def test_with_create_vega_settings_off_the_job_only_reports(self, world: World) -> None:
        world.job_params["create_vega_settings"] = False
        world.secops.grouping_rule = world.secops.tag_rule = False
        world.run_job()
        assert not world.secops.grouping_rule and not world.secops.tag_rule
        assert not world.secops.custom_field_definitions
        warnings = world.logger.messages("warn")
        assert any("no alert grouping rule" in line for line in warnings) and any(
            "no tag rule" in line for line in warnings
        )

    def test_settings_are_looked_at_once_an_hour(self, world: World) -> None:
        world.cycle(30, connector=False)
        assert world.secops.calls.count("grouping_rules") == 1
        world.cycle(40, connector=False)
        assert world.secops.calls.count("grouping_rules") == 2

    def test_a_platform_whose_settings_cannot_be_read_does_not_stop_the_sync(self, world: World) -> None:
        world.secops.failing.update({"grouping_rules", "tag_rules", "custom_fields"})
        world.connector_params["grouping_verified"] = "true"
        incident, case = _one_case(world)
        assert case.name == "[Malicious] Account takeover" and len(case.insights) == 1
        assert not world.job_failures


class TestStatus:
    def test_resolving_in_vega_closes_the_case_with_the_mapped_reason(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.resolve(incident, "BENIGN", "Approved travel")
        world.settle()
        assert case.status == CLOSED
        assert case.closure["reason"] == "NotMalicious"
        assert (
            case.closure["comment"] == f"[Vega] {incident.display_id} was resolved in Vega as Benign: Approved travel"
        )

    @pytest.mark.parametrize(
        ("reason", "held", "expected"),
        [
            ("Malicious", "SUSPICIOUS", "SUSPICIOUS"),
            ("Malicious", "MALICIOUS", "MALICIOUS"),
            ("Malicious", "BENIGN", "MALICIOUS"),
            ("Malicious", "INCONCLUSIVE", "MALICIOUS"),
            ("NotMalicious", "MALICIOUS", "BENIGN"),
            ("NotMalicious", "SUSPICIOUS", "BENIGN"),
            ("NotMalicious", "INCONCLUSIVE", "BENIGN"),
            ("NotMalicious", "BENIGN", "BENIGN"),
            ("Inconclusive", "MALICIOUS", "INCONCLUSIVE"),
            ("Inconclusive", "SUSPICIOUS", "INCONCLUSIVE"),
            ("Inconclusive", "BENIGN", "INCONCLUSIVE"),
            ("Inconclusive", "INCONCLUSIVE", "INCONCLUSIVE"),
            ("Maintenance", "MALICIOUS", "MALICIOUS"),
            ("Maintenance", "SUSPICIOUS", "SUSPICIOUS"),
            ("Maintenance", "BENIGN", "BENIGN"),
            ("Maintenance", "INCONCLUSIVE", "INCONCLUSIVE"),
        ],
    )
    def test_closing_the_case_resolves_the_incident_and_changes_its_verdict_only_where_the_close_disagrees(
        self, world: World, reason: str, held: str, expected: str
    ) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.vega.edit(incident, ai_verdict=held)
        world.settle()
        world.secops.analyst_close(case, reason, "Other", "Checked with the owner")
        world.settle()
        assert incident.user_status == "RESOLVED"
        assert incident.verdict == expected
        assert incident.ai_verdict == held
        assert case.status == CLOSED

    def test_a_close_that_changes_the_verdict_carries_what_the_analyst_chose_and_wrote(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.secops.analyst_close(case, "NotMalicious", "Legit action", "Approved travel, confirmed with the user")
        world.settle()
        words = "Closed in Google SecOps as Not malicious (Legit action): Approved travel, confirmed with the user"
        assert incident.analyst_verdict == "BENIGN"
        # The verdict reasoning is what the analyst chose and wrote, not a conclusion the integration made up.
        assert incident.analyst_reasoning == words
        assert incident.comments[-1]["text"] == f"[SecOps] {words}"

    def test_a_close_that_keeps_the_verdict_gives_vega_the_analysts_reason_for_resolving(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.secops.analyst_close(case, "Malicious", "Phishing", "Credentials reset")
        world.settle()
        words = "Closed in Google SecOps as Malicious (Phishing): Credentials reset"
        # Vega's API takes the reason of a resolution as the reasoning of the verdict the incident keeps.
        assert world.vega.verdicts_received == [{"value": "SUSPICIOUS", "reasoning": words}]
        assert incident.user_status == "RESOLVED"
        assert incident.verdict == "SUSPICIOUS"
        assert incident.comments[-1]["text"] == f"[SecOps] {words}"

    def test_a_close_without_a_closing_comment_changes_the_verdict_and_writes_no_reasoning(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.vega.edit(incident, analyst_verdict="MALICIOUS", analyst_reasoning="Seen on two hosts")
        world.settle()
        world.secops.analyst_close(case, "NotMalicious", "Other", "")
        world.settle()
        assert world.vega.verdicts_received == [{"value": "BENIGN"}]
        assert incident.analyst_reasoning == "Seen on two hosts"
        assert incident.comments[-1]["text"] == "[SecOps] Closed in Google SecOps as Not malicious (Other)."

    def test_a_close_that_keeps_the_verdict_without_a_closing_comment_leaves_verdict_and_reasoning_alone(
        self, world: World
    ) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.vega.edit(incident, analyst_verdict="MALICIOUS", analyst_reasoning="Seen on two hosts")
        world.settle()
        world.secops.analyst_close(case, "Malicious", "Other", "")
        world.settle()
        assert world.vega.verdicts_received == []
        assert incident.user_status == "RESOLVED"
        assert (incident.analyst_verdict, incident.analyst_reasoning) == ("MALICIOUS", "Seen on two hosts")

    def test_a_maintenance_close_says_nothing_about_the_verdict(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.secops.analyst_close(case, "Maintenance", "Lab test", "Rule under test")
        world.settle()
        assert world.vega.verdicts_received == []
        assert incident.user_status == "RESOLVED"
        assert (
            incident.comments[-1]["text"]
            == "[SecOps] Closed in Google SecOps as Maintenance (Lab test): Rule under test"
        )

    def test_one_close_reaches_vega_once_however_often_the_job_runs(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.secops.analyst_close(case, "NotMalicious", "Legit action", "Approved travel")
        world.settle()
        world.cycle(30, connector=False)
        assert len(world.vega.verdicts_received) == 1
        assert [c["text"] for c in incident.comments if "Closed in Google SecOps" in c["text"]] == [
            "[SecOps] Closed in Google SecOps as Not malicious (Legit action): Approved travel"
        ]

    def test_a_reopen_travels_both_ways(self, world: World) -> None:
        incident, case = _one_case(world)
        world.secops.analyst_close(case, "Inconclusive")
        world.settle()
        world.secops.analyst_reopen(case)
        world.settle()
        assert incident.user_status == "OPEN"
        world.vega.resolve(incident, "MALICIOUS")
        world.settle()
        assert case.status == CLOSED
        world.vega.reopen(incident)
        world.settle()
        assert case.status == OPEN and incident.user_status == "OPEN"

    def test_an_incident_ingested_already_resolved_closes_its_case_and_is_not_reopened(self, world: World) -> None:
        world.connector_params["incident_user_statuses"] = "OPEN,IN REVIEW,ON HOLD,RESOLVED"
        incident = world.vega.add_incident("Already resolved", signals=1)
        world.vega.resolve(incident, "MALICIOUS")
        world.settle()
        assert incident.user_status == "RESOLVED"
        assert world.secops.case_of(incident.id).status == CLOSED

    def test_an_unrelated_secops_touch_does_not_reopen_a_resolved_incident(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.resolve(incident, "MALICIOUS")
        world.wait(2)
        world.secops.analyst_comment(case, "Looking at this now")
        world.settle()
        assert incident.user_status == "RESOLVED"
        assert case.status == CLOSED

    def test_vega_updates_on_a_closed_case_change_nothing(self, world: World) -> None:
        incident, case = _one_case(world)
        world.secops.analyst_close(case, "Malicious")
        world.settle()
        world.vega.edit(incident, severity="LOW", labels=["late-label"])
        world.settle()
        assert case.status == CLOSED and incident.user_status == "RESOLVED"
        assert not world.logger.messages("error")

    def test_in_review_and_on_hold_keep_the_case_open(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.edit(incident, user_status="IN_REVIEW")
        world.settle()
        world.vega.edit(incident, user_status="ON_HOLD")
        world.settle()
        assert case.status == OPEN and incident.user_status == "ON_HOLD"

    def test_one_way_mode_closes_cases_from_vega_but_never_resolves_in_vega(self, world: World) -> None:
        world.job_params[STATUS] = False
        incident, case = _one_case(world)
        world.secops.analyst_close(case, "Malicious")
        world.settle()
        assert incident.user_status == "OPEN"
        other, other_case = _one_case(world)
        world.vega.resolve(other, "MALICIOUS")
        world.settle()
        assert other_case.status == CLOSED


class TestAssignee:
    def test_the_vega_assignee_becomes_the_case_owner(self, world: World) -> None:
        incident, case = _one_case(world, assignees=["dana@example.com"])
        assert case.assignee == "u-dana"

    def test_assigning_the_case_assigns_the_incident(self, world: World) -> None:
        incident, case = _one_case(world)
        world.secops.analyst_assign(case, "u-omar")
        world.settle()
        assert incident.assignees == ["omar@example.com"]

    def test_an_assignee_added_in_vega_becomes_the_owner_and_the_others_stay(self, world: World) -> None:
        incident, case = _one_case(world, assignees=["dana@example.com"])
        world.vega.edit(incident, assignees=["dana@example.com", "omar@example.com"])
        world.settle()
        assert case.assignee == "u-omar"
        assert incident.assignees == ["dana@example.com", "omar@example.com"]

    def test_a_case_given_to_a_role_takes_the_owner_off_the_incident(self, world: World) -> None:
        incident, case = _one_case(world)
        assert case.assignee == "@Tier1"
        world.vega.edit(incident, assignees=["omar@example.com"])
        world.settle()
        assert case.assignee == "u-omar"
        world.secops.analyst_assign(case, "@Tier2")
        world.settle()
        assert incident.assignees == []
        assert case.assignee == "@Tier2"

    def test_a_new_owner_takes_the_previous_owners_place_and_keeps_the_co_assignees(self, world: World) -> None:
        world.secops.users.append({
            "userName": "u-lee",
            "displayName": "Lee Park",
            "email": "lee@example.com",
            "firstName": "Lee",
            "lastName": "Park",
            "accountState": 1,
        })
        incident, case = _one_case(world, assignees=["dana@example.com"])
        world.vega.edit(incident, assignees=["dana@example.com", "lee@example.com"])
        world.settle()
        assert case.assignee == "u-lee"
        world.secops.analyst_assign(case, "u-omar")
        world.settle()
        assert incident.assignees == ["dana@example.com", "omar@example.com"]
        assert case.assignee == "u-omar"

    def test_the_owner_taken_off_in_vega_hands_the_case_to_the_next_assignee_or_back_to_its_role(
        self, world: World
    ) -> None:
        incident, case = _one_case(world, assignees=["dana@example.com", "omar@example.com"])
        owner = case.assignee
        world.vega.edit(incident, assignees=[email for email in incident.assignees if not email.startswith(owner[2:])])
        world.settle()
        assert case.assignee in ("u-dana", "u-omar") and case.assignee != owner
        world.vega.edit(incident, assignees=[])
        world.settle()
        assert case.assignee == "@Tier1"

    def test_a_change_on_both_sides_between_two_syncs_keeps_the_secops_owner_and_vegas_other_change(
        self, world: World
    ) -> None:
        world.secops.users.append({
            "userName": "u-lee",
            "displayName": "Lee Park",
            "email": "lee@example.com",
            "firstName": "Lee",
            "lastName": "Park",
            "accountState": 1,
        })
        incident, case = _one_case(world, assignees=["dana@example.com"])
        world.secops.analyst_assign(case, "u-omar")
        world.vega.edit(incident, assignees=["dana@example.com", "lee@example.com"])
        world.settle()
        assert case.assignee == "u-omar"
        assert incident.assignees == ["lee@example.com", "omar@example.com"]
        world.cycle(6)
        assert case.assignee == "u-omar" and incident.assignees == ["lee@example.com", "omar@example.com"]

    def test_an_owner_who_is_no_vega_user_only_takes_the_previous_owner_off(self, world: World) -> None:
        incident, case = _one_case(world, assignees=["dana@example.com"])
        world.vega.assignable = {"dana@example.com"}
        world.secops.analyst_assign(case, "u-omar")
        world.settle()
        assert incident.assignees == []
        assert case.assignee == "u-omar"
        assert not world.job_failures
        writes = [operation for _at, operation in world.vega.calls if operation == "updateIncidents"]
        world.cycle(6)
        assert [operation for _at, operation in world.vega.calls if operation == "updateIncidents"] == writes

    def test_the_reported_sequence_ends_with_the_secops_owner_in_vega(self, world: World) -> None:
        """One analyst, then another, then a role in SecOps, then two assignees in Vega."""
        incident, case = _one_case(world, assignees=["dana@example.com"])
        world.secops.analyst_assign(case, "u-omar")
        world.settle()
        world.secops.analyst_assign(case, "u-dana")
        world.secops.analyst_assign(case, "@Administrator")
        world.settle()
        assert incident.assignees == [] and case.assignee == "@Administrator"
        world.vega.edit(incident, assignees=["omar@example.com"])
        world.settle()
        assert case.assignee == "u-omar"
        world.cycle(6)
        assert case.assignee == "u-omar" and incident.assignees == ["omar@example.com"]

    def test_a_vega_assignee_without_a_secops_user_is_skipped_quietly(self, world: World) -> None:
        incident, case = _one_case(world, assignees=["nobody@example.com"])
        world.settle()
        assert case.assignee == "@Tier1"
        assert not world.logger.messages("error")

    def test_an_unrelated_vega_update_does_not_undo_a_reassignment(self, world: World) -> None:
        incident, case = _one_case(world, assignees=["dana@example.com"])
        world.secops.analyst_assign(case, "u-omar")
        world.wait(3)
        world.vega.edit(incident, labels=["vip"])
        world.settle()
        assert case.assignee == "u-omar"
        assert incident.assignees == ["omar@example.com"]
