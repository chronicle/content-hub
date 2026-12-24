"""Two-way sync of what a case says: comments, tags, title, description, insight, alerts and entities."""

from __future__ import annotations

from typing import TYPE_CHECKING

from vega.tests.sim.world import copies

if TYPE_CHECKING:
    from vega.tests.sim.world import World

COMMENTS = "sync_comments_both_ways"


def _signal_alerts(case: object) -> list[object]:
    return [alert for alert in case.alerts if ":signal:" in alert.ticket_id]


def _one_case(world: World, **fields: object) -> tuple[object, object]:
    incident = world.vega.add_incident("Account takeover", signals=2, **fields)
    world.settle()
    return incident, world.secops.case_of(incident.id)


class TestComments:
    def test_comments_are_copied_once_in_each_direction_and_never_back(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.add_comment(incident, "Confirmed with the user", author="Dana Levi")
        world.secops.analyst_comment(case, "Blocked the IP", author="Omar Haddad")
        world.cycle(8)
        assert len(copies(world.secops.comment_texts(case), "Vega", "Dana Levi", "Confirmed with the user")) == 1
        assert len(copies([row["text"] for row in incident.comments], "SecOps", "Omar Haddad", "Blocked the IP")) == 1
        assert len(case.comments) == 2 and len(incident.comments) == 2

    def test_a_comment_alone_reaches_secops_although_vega_does_not_report_it_as_a_change(self, world: World) -> None:
        incident, case = _one_case(world)
        updated = incident.updated_ms
        world.vega.add_comment(incident, "Only a comment")
        world.cycle(3)
        assert incident.updated_ms == updated
        assert copies(world.secops.comment_texts(case), "Vega", "Dana Levi", "Only a comment")

    def test_two_comments_with_the_same_words_both_arrive_once(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.add_comment(incident, "ack")
        world.cycle(3)
        world.vega.add_comment(incident, "ack", author="Omar Haddad")
        world.cycle(8)
        texts = world.secops.comment_texts(case)
        assert len(copies(texts, "Vega", "Dana Levi", "ack")) == 1
        assert len(copies(texts, "Vega", "Omar Haddad", "ack")) == 1
        assert len(case.comments) == 2 and len(incident.comments) == 2

    def test_a_copy_an_analyst_deleted_is_not_posted_again(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.add_comment(incident, "Seen once")
        world.cycle(3)
        case.comments.clear()
        world.secops._touch(case)
        world.cycle(6)
        assert not case.comments

    def test_a_comment_that_secops_marks_deleted_is_not_copied_to_vega(self, world: World) -> None:
        incident, case = _one_case(world)
        world.secops.analyst_comment(case, "Typo, removed")
        case.comments[-1]["is_deleted"] = True
        world.cycle(4)
        assert not incident.comments

    def test_one_way_mode_copies_vega_comments_only(self, world: World) -> None:
        world.job_params[COMMENTS] = False
        incident, case = _one_case(world)
        world.vega.add_comment(incident, "From Vega")
        world.secops.analyst_comment(case, "From SecOps")
        world.cycle(4)
        assert copies(world.secops.comment_texts(case), "Vega", "Dana Levi", "From Vega")
        assert [row["text"] for row in incident.comments] == ["From Vega"]

    def test_existing_vega_comments_are_on_a_new_case(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover", signals=1)
        world.vega.add_comment(incident, "Earlier note")
        world.settle()
        texts = world.secops.comment_texts(world.secops.case_of(incident.id))
        assert len(texts) == 1 and copies(texts, "Vega", "Dana Levi", "Earlier note")


class TestTags:
    def test_labels_and_the_verdict_become_tags(self, world: World) -> None:
        incident, case = _one_case(world, labels=["vip", "finance"])
        assert case.tags == ["Vega", "vip", "finance", "Vega Verdict: Malicious"]

    def test_the_verdict_tag_follows_the_verdict_and_there_is_only_one(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.vega.edit(incident, analyst_verdict="BENIGN")
        world.settle()
        assert [tag for tag in case.tags if tag.startswith("Vega Verdict")] == ["Vega Verdict: Benign"]

    def test_no_verdict_tag_while_vega_has_no_verdict(self, world: World) -> None:
        world.connector_params["incident_investigation_statuses"] = ""
        incident, case = _one_case(world, ai_verdict="NA", investigation_status="INVESTIGATING")
        assert not [tag for tag in case.tags if tag.startswith("Vega Verdict")]

    def test_a_label_removed_in_vega_is_removed_and_analyst_tags_stay(self, world: World) -> None:
        incident, case = _one_case(world, labels=["vip", "finance"])
        world.secops.analyst_add_tag(case, "my-own-tag")
        world.vega.edit(incident, labels=["finance"])
        world.settle()
        assert "vip" not in case.tags
        assert "my-own-tag" in case.tags and "finance" in case.tags and "Vega" in case.tags

    def test_a_tag_whose_removal_failed_is_still_removed_later(self, world: World) -> None:
        incident, case = _one_case(world, labels=["vip", "finance"])
        world.secops.failing.add("remove_tag")
        world.vega.edit(incident, labels=["finance"])
        world.cycle(3)
        assert "vip" in case.tags
        world.secops.failing.discard("remove_tag")
        world.cycle(40)
        assert "vip" not in case.tags and "finance" in case.tags
        assert not world.job_failures

    def test_a_tag_whose_removal_failed_is_removed_with_the_next_change_at_the_latest(self, world: World) -> None:
        incident, case = _one_case(world, labels=["vip", "finance"])
        world.secops.failing.add("remove_tag")
        world.vega.edit(incident, labels=["finance"])
        world.cycle(120)
        world.secops.failing.discard("remove_tag")
        assert "vip" in case.tags
        world.vega.edit(incident, severity="LOW")
        world.settle()
        assert "vip" not in case.tags

    def test_a_label_an_analyst_also_added_by_hand_stays_while_tags_travel_one_way(self, world: World) -> None:
        world.job_params["sync_tags_both_ways"] = False
        incident, case = _one_case(world, labels=["finance"])
        world.secops.analyst_add_tag(case, "vip")
        world.vega.edit(incident, labels=["finance", "vip"])
        world.settle()
        world.vega.edit(incident, labels=["finance"])
        world.settle()
        # The tag was on the case before Vega had the label: it is the analyst's.
        assert "vip" in case.tags

    def test_more_tags_than_vega_takes_in_one_request_all_become_labels(self, world: World) -> None:
        incident, case = _one_case(world)
        tags = [f"tag-{number}" for number in range(130)]
        for tag in tags:
            world.secops.analyst_add_tag(case, tag)
        world.cycle(40)
        assert set(tags) <= set(incident.labels)
        assert not world.job_failures

    def test_a_tag_added_in_secops_becomes_a_label_and_its_removal_removes_it(self, world: World) -> None:
        incident, case = _one_case(world, labels=["finance"])
        world.secops.analyst_add_tag(case, "SecOps test")
        world.settle()
        assert incident.labels == ["finance", "SecOps test"]
        assert any("1 Vega label(s) added to" in line for line in world.logger.messages("info"))
        world.secops.analyst_remove_tag(case, "finance")
        world.settle()
        assert incident.labels == ["SecOps test"]
        world.cycle(6)
        assert sorted(case.tags) == ["SecOps test", "Vega", "Vega Verdict: Malicious"]
        assert incident.labels == ["SecOps test"]

    def test_a_label_removed_in_vega_removes_the_tag_an_analyst_added(self, world: World) -> None:
        incident, case = _one_case(world)
        world.secops.analyst_add_tag(case, "vip")
        world.settle()
        assert incident.labels == ["vip"]
        world.vega.edit(incident, labels=[])
        world.settle()
        assert "vip" not in case.tags

    def test_tags_from_before_the_job_and_the_integrations_own_tags_stay_out_of_vega(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover", signals=2)
        world.run_connector()
        case = world.secops.case_of(incident.id)
        world.secops.analyst_add_tag(case, "from-a-tag-rule")
        world.settle()
        assert incident.labels == []
        assert "from-a-tag-rule" in case.tags and "Vega Verdict: Malicious" in case.tags

    def test_a_key_that_may_not_change_labels_leaves_the_tag_in_secops_and_says_so_once(self, world: World) -> None:
        world.vega.labels_permitted = False
        incident, case = _one_case(world)
        world.secops.analyst_add_tag(case, "vip")
        world.settle()
        world.cycle(6)
        assert incident.labels == [] and "vip" in case.tags
        assert len([line for line in world.logger.messages("warn") if "LabelsWrite" in line]) == 1
        assert not world.job_failures

    def test_a_tag_vega_refused_becomes_a_label_once_the_key_may_change_labels(self, world: World) -> None:
        world.vega.labels_permitted = False
        incident, case = _one_case(world)
        world.secops.analyst_add_tag(case, "vip")
        world.settle()
        assert incident.labels == []
        world.vega.labels_permitted = True
        world.cycle(62, connector=False)
        assert incident.labels == ["vip"] and "vip" in case.tags
        assert not world.job_failures

    def test_a_tag_removal_vega_refused_removes_the_label_once_the_key_may_change_labels(self, world: World) -> None:
        incident, case = _one_case(world)
        world.secops.analyst_add_tag(case, "vip")
        world.settle()
        assert incident.labels == ["vip"]
        world.vega.labels_permitted = False
        world.secops.analyst_remove_tag(case, "vip")
        world.settle()
        # Still owed to Vega: the label is not taken for a new one and put back on the case.
        assert incident.labels == ["vip"] and "vip" not in case.tags
        world.vega.labels_permitted = True
        world.cycle(62, connector=False)
        assert incident.labels == [] and "vip" not in case.tags

    def test_a_key_that_may_not_change_labels_is_asked_again_once_an_hour_not_every_run(self, world: World) -> None:
        world.vega.labels_permitted = False
        incident, case = _one_case(world)
        world.secops.analyst_add_tag(case, "vip")
        world.cycle(130, connector=False)
        asked = [operation for _at, operation in world.vega.calls if operation == "listLabels"]
        warned = [line for line in world.logger.messages("warn") if "LabelsWrite" in line]
        assert len(asked) == len(warned) == 3
        assert incident.labels == [] and not world.job_failures

    def test_a_label_vega_failed_to_write_is_written_on_a_later_run(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.failing_operations["modifyObjectLabels"] = "Internal server error"
        world.secops.analyst_add_tag(case, "vip")
        world.settle()
        assert incident.labels == []
        del world.vega.failing_operations["modifyObjectLabels"]
        world.cycle(10, connector=False)
        assert incident.labels == ["vip"]

    def test_a_signals_labels_stay_on_its_alert_and_are_not_case_tags(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover", signals=1, signal_fields={"labels": ["okta"]})
        world.settle()
        case = world.secops.case_of(incident.id)
        assert sorted(case.tags) == ["Vega", "Vega Verdict: Malicious"]
        assert any("okta" in str(event.get("labels", "")) for event in case.alerts[0].events)

    def test_the_vega_tag_is_put_back_when_the_tag_rule_is_missing(self, world: World) -> None:
        incident, case = _one_case(world)
        case.tags.remove("Vega")
        world.vega.edit(incident, labels=["vip"])
        world.settle()
        assert "Vega" in case.tags


class TestTitleAndDescription:
    def test_the_description_is_the_conclusion_only(self, world: World) -> None:
        actions = [
            {"name": "Revoke sessions", "description": "End every active session.", "actionKey": "k"},
            {"name": "Reset password", "description": "", "actionKey": "k"},
        ]
        incident, case = _one_case(world, actions=actions)
        assert case.description == incident.summary
        assert "https://" not in case.description and "Revoke sessions" not in case.description

    def test_a_long_summary_is_cut_at_the_end_of_a_sentence(self, world: World) -> None:
        sentences = [f"Sentence {number} describes one more step of the attack in some detail." for number in range(30)]
        incident, case = _one_case(world, summary=" ".join(sentences))
        summary = case.description.splitlines()[0]
        assert summary.endswith("in some detail.") and summary.startswith("Sentence 0 ")
        assert 900 < len(summary) <= 1000

    def test_an_investigation_that_failed_says_so(self, world: World) -> None:
        world.connector_params["incident_investigation_statuses"] = ""
        incident, case = _one_case(
            world, investigation_status="FAILED", summary="", findings=[], actions=[], ai_verdict="NA"
        )
        assert case.description.startswith("Vega could not complete its investigation of this incident.")
        assert not case.insights

    def test_a_case_that_holds_only_part_of_the_signals_says_so(self, world: World) -> None:
        world.connector_params["max_alerts_in_case"] = "3"
        incident = world.vega.add_incident("Noisy", signals=8)
        world.settle()
        case = world.secops.case_of(incident.id)
        assert len(case.alerts) == 3
        assert "This case shows 3 of the incident's 8 signals; the others are in Vega." in case.description.splitlines()

    def test_a_new_conclusion_replaces_the_description(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.complete_investigation(incident, summary="The sign-ins came from an approved VPN.")
        world.settle()
        assert case.description.splitlines()[0] == "The sign-ins came from an approved VPN."

    def test_a_description_longer_than_secops_allows_is_cut(self, world: World) -> None:
        incident, case = _one_case(world, summary="word " * 600)
        assert 900 < len(case.description) <= 1000
        assert not world.logger.messages("warn")

    def test_a_description_an_analyst_wrote_stays_for_good(self, world: World) -> None:
        incident, case = _one_case(world)
        world.secops.analyst_edit(case, description="My own notes")
        world.vega.edit(incident, severity="LOW")
        world.settle()
        assert case.description == "My own notes"
        world.vega.complete_investigation(
            incident, summary="New conclusion.", ai_verdict="SUSPICIOUS", findings=["The forwarding rule is gone."]
        )
        world.settle()
        assert case.description == "My own notes"
        # The new conclusion still reaches the analyst, as an insight.
        assert len(case.insights) == 2 and "The forwarding rule is gone." in case.insights[-1]["content"]

    def test_the_title_shows_the_verdict_first_and_no_incident_id(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        assert case.name == "[Suspicious] Account takeover"
        assert incident.display_id not in case.name

    def test_the_title_follows_the_verdict(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.settle()
        assert case.name == "[Malicious] Account takeover"
        world.vega.edit(incident, analyst_verdict="BENIGN")
        world.settle()
        assert case.name == "[Benign] Account takeover"

    def test_the_title_follows_a_rename_in_vega(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.edit(incident, name="Okta account takeover of j.smith")
        world.settle()
        assert case.name == "[Malicious] Okta account takeover of j.smith"

    def test_the_title_is_set_when_secops_names_cases_after_something_else(self, world: World) -> None:
        world.secops.case_name_from = "name"
        incident, case = _one_case(world)
        assert case.name == "[Malicious] Account takeover"

    def test_an_earlier_title_of_the_integration_that_secops_puts_back_is_replaced_and_not_kept(
        self, world: World
    ) -> None:
        """Each alert carries the title of its time as rule generator; SecOps may name a case after one again."""
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.settle()
        assert case.name == "[Malicious] Account takeover"
        world.secops.analyst_edit(case, name="[Suspicious] Account takeover")
        world.vega.edit(incident, ai_verdict="BENIGN")
        world.settle()
        assert case.name == "[Benign] Account takeover"

    def test_a_very_long_incident_name_is_cut_to_what_a_case_title_holds(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover " * 30, signals=1)
        world.settle()
        case = world.secops.case_of(incident.id)
        assert case.name.startswith("[Malicious] Account takeover") and len(case.name) <= 200

    def test_a_name_an_analyst_wrote_stays_and_keeps_the_verdict_in_front(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.secops.analyst_edit(case, name="P1 - CFO account")
        world.vega.edit(incident, severity="LOW")
        world.settle()
        assert case.name == "[Suspicious] P1 - CFO account"
        world.vega.edit(incident, ai_verdict="MALICIOUS", name="Renamed in Vega")
        world.settle()
        assert case.name == "[Malicious] P1 - CFO account"
        writes = world.secops.calls.count("set_title")
        world.vega.add_comment(incident, "A note")
        world.cycle(6)
        assert world.secops.calls.count("set_title") == writes

    def test_an_analyst_who_edits_the_name_behind_the_verdict_keeps_that_name(self, world: World) -> None:
        incident, case = _one_case(world, ai_verdict="SUSPICIOUS")
        world.secops.analyst_edit(case, name="[Suspicious] Account takeover (CFO, IR-4411)")
        world.vega.edit(incident, ai_verdict="MALICIOUS")
        world.settle()
        assert case.name == "[Malicious] Account takeover (CFO, IR-4411)"
        world.secops.analyst_edit(case, name="Account takeover of the CFO")
        world.vega.edit(incident, ai_verdict="BENIGN")
        world.settle()
        assert case.name == "[Benign] Account takeover of the CFO"


class TestInsight:
    def test_one_insight_when_the_investigation_is_complete(self, world: World) -> None:
        incident, case = _one_case(world, analyst_reasoning="Mailbox rule forwards to an outside address.")
        assert [insight["title"] for insight in case.insights] == [f"{incident.display_id}: Malicious"]
        content = case.insights[0]["content"]
        # The link to the incident comes first, then why Vega decided, then what it found.
        assert content.startswith(f"<div><p><a href='https://app.vega.io/incidents/list/{incident.id}'")
        assert "<p>Mailbox rule forwards to an outside address.</p>" in content
        assert incident.findings[0] in content
        assert case.insights[0]["severity"] == 2

    def test_the_insight_leaves_out_what_the_case_shows_elsewhere(self, world: World) -> None:
        incident, case = _one_case(
            world,
            assets=[{"type": "USER", "value": "j.morgan@example.com"}, {"type": "HOSTNAME", "value": "FIN-LT-0482"}],
            observables=[{"type": "IPV4", "value": "198.51.100.47"}],
        )
        content = case.insights[0]["content"]
        assert incident.summary not in content, "the summary is the case description"
        assert "FIN-LT-0482" not in content and "198.51.100.47" not in content, "assets and indicators are entities"
        assert "Malicious" not in content, "the verdict is in the title, a tag and a field"

    def test_a_new_investigation_with_new_findings_posts_one_updated_insight(self, world: World) -> None:
        incident, case = _one_case(world, findings=[f"Finding {number}" for number in range(8)])
        world.vega.complete_investigation(incident, findings=[f"Finding {number}" for number in range(9)])
        world.cycle(6)
        assert [insight["title"] for insight in case.insights] == [
            f"{incident.display_id}: Malicious",
            f"{incident.display_id}: Malicious (updated)",
        ]
        assert "Finding 8" in case.insights[1]["content"]
        # The same investigation read again, letter case and spacing aside, posts nothing more.
        world.vega.complete_investigation(incident, findings=[f"finding  {number}" for number in range(9)])
        world.cycle(6)
        assert len(case.insights) == 2

    def test_routine_updates_post_no_new_insight(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.edit(incident, severity="LOW", labels=["vip"], assignees=["dana@example.com"])
        world.vega.add_comment(incident, "note")
        world.vega.attach_signal(incident)
        world.secops.analyst_comment(case, "note from secops")
        world.cycle(6)
        world.vega.edit(incident, user_status="IN_REVIEW")
        world.cycle(6)
        assert len(case.insights) == 1

    def test_a_new_conclusion_posts_one_updated_insight(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.complete_investigation(
            incident, ai_verdict="BENIGN", summary="Approved VPN.", findings=["VPN egress matches"]
        )
        world.cycle(6)
        assert [insight["title"] for insight in case.insights] == [
            f"{incident.display_id}: Malicious",
            f"{incident.display_id}: Benign (was Malicious)",
        ]
        assert "VPN egress matches" in case.insights[1]["content"]
        assert case.insights[1]["severity"] == 0

    def test_a_reworded_summary_or_new_actions_alone_post_no_new_insight(self, world: World) -> None:
        actions = [{"name": "Revoke sessions", "description": "End every active session.", "actionKey": "k"}]
        incident, case = _one_case(world, actions=actions)
        world.vega.complete_investigation(
            incident,
            summary="Reworded after a new signal.",
            actions=[{"name": "Block sender", "description": "", "actionKey": "k"}],
        )
        world.cycle(6)
        assert len(case.insights) == 1
        assert case.description == "Reworded after a new signal."

    def test_reasoning_an_analyst_writes_in_vega_posts_an_updated_insight(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.edit(incident, analyst_verdict="MALICIOUS", analyst_reasoning="Confirmed with the user by phone.")
        world.cycle(6)
        assert case.insights[-1]["title"] == f"{incident.display_id}: Malicious (updated)"
        assert "<p>Confirmed with the user by phone.</p>" in case.insights[-1]["content"]

    def test_the_insight_holds_the_findings_the_response_and_the_attack_timeline(self, world: World) -> None:
        actions = [
            {"name": "Isolate the host", "description": "Contain FIN-LT-0482.", "actionKey": "isolate_endpoint"},
            {"name": "Rotate the credentials", "description": "Rotate what was read.", "actionKey": None},
        ]
        timeline = [
            {"id": "1", "timestamp": "2026-12-15T16:11:36Z", "summary": "Administrator logged on over SSH."},
            {"id": "2", "timestamp": "2026-12-15T16:15:36Z", "summary": "The dump was posted out."},
        ]
        incident, case = _one_case(
            world, actions=actions, timeline=timeline, findings=[f"Finding {n}" for n in range(9)]
        )
        content = case.insights[0]["content"]
        assert all(f"Finding {n}" in content for n in range(9)) and "More" not in content
        assert (
            "<b>Recommended response (in Vega)</b><ul><li><b>Isolate the host</b> Contain FIN-LT-0482.</li></ul>"
            in content
        )
        assert (
            "<b>Suggested next steps</b><ul><li><b>Rotate the credentials</b> Rotate what was read.</li></ul>"
            in content
        )
        assert "<b>Dec 15 16:11 UTC</b> Administrator logged on over SSH." in content
        assert content.index("Recommended response") < content.index("Attack timeline")

    def test_a_change_of_letter_case_or_spacing_posts_no_new_insight(self, world: World) -> None:
        incident, case = _one_case(world)
        world.vega.complete_investigation(
            incident,
            summary="  " + incident.summary.upper().replace(" ", "  "),
            findings=[item.upper() for item in incident.findings],
        )
        world.cycle(6)
        assert len(case.insights) == 1

    def test_closing_and_reopening_the_case_does_not_repeat_its_own_closure_as_an_insight(self, world: World) -> None:
        incident, case = _one_case(world)
        world.secops.analyst_close(case, "Malicious", comment="Blocked and reset.")
        world.settle()
        assert incident.user_status == "RESOLVED" and "Blocked and reset." in incident.analyst_reasoning
        world.secops.analyst_reopen(case)
        world.cycle(6)
        assert incident.user_status == "OPEN"
        assert len(case.insights) == 1

    def test_no_insight_before_the_investigation_ends(self, world: World) -> None:
        world.connector_params["incident_investigation_statuses"] = ""
        incident, case = _one_case(
            world, investigation_status="INVESTIGATING", summary="", findings=[], ai_verdict="NA"
        )
        assert not case.insights
        assert case.description.startswith("Vega is still investigating this incident.")
        world.vega.complete_investigation(incident, ai_verdict="MALICIOUS", summary="Confirmed.", findings=["x"])
        world.settle()
        assert len(case.insights) == 1
        assert case.description.splitlines()[0] == "Confirmed."
        assert case.name == "[Malicious] Account takeover"

    def test_a_long_investigation_still_fits_the_insights_widget(self, world: World) -> None:
        incident, case = _one_case(
            world,
            summary="sentence " * 400,
            findings=[f"finding {index} " * 40 for index in range(12)],
            actions=[
                {"name": f"Action {index}", "description": "do it " * 60, "actionKey": "k"} for index in range(12)
            ],
            assets=[{"type": "EMAIL", "value": f"user{index}@example.com"} for index in range(40)],
        )
        content = case.insights[0]["content"]
        assert len(content) <= 20000
        assert all(f"finding {index} " in content for index in range(12))

    def test_text_from_vega_cannot_inject_markup(self, world: World) -> None:
        incident, case = _one_case(world, summary="<script>alert(1)</script>", findings=["<img src=x>"])
        content = case.insights[0]["content"]
        assert "<script>" not in content and "<img" not in content


class TestClosingOneAlert:
    """SecOps moves an alert that is closed on its own into a new, closed case. Nothing changes in Vega."""

    def test_closing_one_alert_does_not_resolve_the_incident_or_close_its_case(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover", signals=3)
        world.settle()
        case = world.secops.case_of(incident.id)
        moved = world.secops.analyst_close_alert(case, _signal_alerts(case)[0])
        world.cycle(10)
        assert incident.user_status == "OPEN"
        assert case.is_open and len(case.alerts) == 2
        assert not moved.is_open
        assert not [1 for _at, operation in world.vega.calls if operation == "mergeIncidents"]
        assert any("closed on their own" in line for line in world.logger.messages("info"))
        assert not world.job_failures

    def test_an_alert_closed_before_the_job_first_saw_its_case_does_not_resolve_the_incident(
        self, world: World
    ) -> None:
        incident = world.vega.add_incident("Account takeover", signals=3)
        world.run_connector()
        case = world.secops.case_of(incident.id)
        world.secops.analyst_close_alert(case, case.alerts[0])
        world.cycle(10)
        assert incident.user_status == "OPEN" and case.is_open

    def test_the_case_keeps_syncing_and_closes_the_incident_when_it_is_closed_itself(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover", signals=3)
        world.settle()
        case = world.secops.case_of(incident.id)
        world.secops.analyst_close_alert(case, case.alerts[0])
        world.cycle(6)
        world.secops.analyst_close(case, "Malicious")
        world.settle()
        assert incident.user_status == "RESOLVED"

    def test_a_whole_case_closed_before_its_first_sync_still_resolves_the_incident(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover", signals=2)
        world.run_connector()
        case = world.secops.case_of(incident.id)
        world.secops.analyst_close(case, "NotMalicious", root_cause="Other")
        world.cycle(10)
        assert incident.user_status == "RESOLVED"


class TestInvestigationEntities:
    """What Vega's investigation found becomes entities of the case; an alert's events stay the signal's own."""

    ASSETS = [{"type": "USERNAME", "value": "a.hickman@example.com"}, {"type": "HOSTNAME", "value": "LT-AHICKMAN"}]
    INDICATORS = [
        {"type": "IP", "value": "203.0.113.41"},
        {"type": "DOMAIN", "value": "okta-account-verify.example"},
        {"type": "SHA256", "value": "a" * 64},
        {"type": "REGISTRY_KEY", "value": "HKLM\\Software\\Run"},
    ]

    def test_assets_and_indicators_are_added_once_to_one_alert_of_the_incident(self, world: World) -> None:
        incident, case = _one_case(world, assets=self.ASSETS, observables=self.INDICATORS)
        assert world.secops.added_entities(case) == sorted([
            ("203.0.113.41", "ADDRESS"),
            ("LT-AHICKMAN", "HOSTNAME"),
            ("a" * 64, "FILEHASH"),
            ("a.hickman@example.com", "USERUNIQNAME"),
            ("okta-account-verify.example", "DOMAIN"),
        ])
        assert sum(1 for alert in case.alerts if alert.entities) == 1
        adds = world.secops.calls.count("add_entity")
        world.vega.add_comment(incident, "A note")
        world.secops.analyst_add_tag(case, "phishing-wave")
        world.cycle(8)
        assert world.secops.calls.count("add_entity") == adds == 5

    def test_what_a_later_investigation_adds_is_added_and_nothing_twice(self, world: World) -> None:
        incident, case = _one_case(world, assets=self.ASSETS)
        world.vega.complete_investigation(incident, observables=[{"type": "IP", "value": "203.0.113.9"}])
        world.settle()
        assert ("203.0.113.9", "ADDRESS") in world.secops.added_entities(case)
        assert len(world.secops.added_entities(case)) == 3

    def test_nothing_is_added_before_the_investigation_ends(self, world: World) -> None:
        incident = world.vega.add_incident(
            "Slow", signals=1, investigation_status="INVESTIGATING", ai_verdict="NA", assets=self.ASSETS
        )
        world.settle()
        case = world.secops.case_of(incident.id)
        assert not world.secops.added_entities(case)
        world.vega.complete_investigation(incident, ai_verdict="MALICIOUS")
        world.settle()
        assert len(world.secops.added_entities(case)) == 2

    def test_an_entity_that_could_not_be_added_is_tried_again(self, world: World) -> None:
        world.secops.failing.add("add_entity")
        incident, case = _one_case(world, assets=self.ASSETS)
        assert not world.secops.added_entities(case) and len(case.insights) == 1
        world.secops.failing.discard("add_entity")
        world.cycle(8)
        assert len(world.secops.added_entities(case)) == 2


class TestLateSignalsBeyondTheLimit:
    """SecOps groups a limited number of alerts into one case. An important signal that arrives after that is named."""

    @staticmethod
    def _full_case(world: World, limit: int = 5) -> tuple[object, object]:
        world.secops.max_alerts_per_case = limit
        incident = world.vega.add_incident("Noisy", signals=limit + 3)
        world.settle()
        case = world.secops.case_of(incident.id)
        assert len(case.alerts) == limit
        return incident, case

    def test_a_high_severity_signal_that_joins_a_full_case_is_named_in_one_comment(self, world: World) -> None:
        incident, case = self._full_case(world)
        late = world.vega.attach_signal(incident, severity="CRITICAL")
        world.vega.attach_signal(incident, severity="LOW")
        world.cycle(15)
        assert len(world.secops.cases_of(incident.id)) == 1 and len(case.alerts) == 5
        notes = [text for text in world.secops.comment_texts(case) if "not in this case" in text]
        assert len(notes) == 1
        assert notes[0].startswith(
            f"[Vega] {incident.display_id} has signals that are not in this case, which is at its limit of 5 alerts."
        )
        assert "1 high-severity or escalated signal: " in notes[0]
        assert late.display_id in notes[0] and "(Critical)" in notes[0]
        assert f"/incidents/list/{incident.id}" in notes[0]
        assert "This case shows 5 of the incident's 10 signals" in case.description
        # Said once, and never copied to Vega as an analyst's comment.
        world.vega.touch(incident)
        world.cycle(15)
        assert len([text for text in world.secops.comment_texts(case) if "not in this case" in text]) == 1
        assert not [row for row in incident.comments if "not in this case" in row["text"]]

    def test_a_low_severity_signal_changes_the_count_in_the_description_and_writes_no_comment(
        self, world: World
    ) -> None:
        incident, case = self._full_case(world)
        world.vega.attach_signal(incident, severity="LOW")
        world.cycle(15)
        assert not [text for text in world.secops.comment_texts(case) if "not in this case" in text]
        assert "This case shows 5 of the incident's 9 signals" in case.description

    def test_signals_left_out_when_the_case_opened_are_counted_and_not_named(self, world: World) -> None:
        incident, case = self._full_case(world)
        world.cycle(15)
        assert not [text for text in world.secops.comment_texts(case) if "not in this case" in text]

    def test_a_signal_the_connector_has_not_sent_yet_is_not_called_left_out(self, world: World) -> None:
        world.secops.max_alerts_per_case = 30
        incident = world.vega.add_incident("Account takeover", signals=3)
        world.settle()
        case = world.secops.case_of(incident.id)
        world.vega.attach_signal(incident, severity="CRITICAL")
        world.cycle(15, connector=False)
        assert not [text for text in world.secops.comment_texts(case) if "not in this case" in text]
