"""One Vega incident is one SecOps case and one signal one alert: ranking, late signals and what stays out."""

from __future__ import annotations

from typing import TYPE_CHECKING

from vega.tests.sim.vega import APP_ORIGIN

if TYPE_CHECKING:
    from vega.tests.sim.world import World


def _signal_alerts(case: object) -> list[object]:
    return [alert for alert in case.alerts if ":signal:" in alert.ticket_id]


def test_one_incident_becomes_one_case_named_after_the_incident(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=3)
    world.settle()
    case = world.secops.case_of(incident.id)
    assert case.name == "[Malicious] Account takeover"
    assert len(_signal_alerts(case)) == 3 and len(case.alerts) == 3
    assert len(world.secops.live_cases()) == 1


def test_alert_carries_the_real_vega_signal_id_and_links(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=1)
    signal = world.vega.signals[incident.signal_ids[0]]
    world.settle()
    (alert,) = world.secops.case_of(incident.id).alerts
    assert alert.name == signal.name
    assert alert.extensions["vega_signal_id"] == signal.display_id
    assert alert.ticket_id == f"Vega:incident:{incident.id}:signal:{signal.id}"
    assert alert.grouping_id == f"Vega:incident:{incident.id}"
    # The detection that raised the signal; the job gives the case the incident's title.
    assert alert.rule_generator == signal.name
    assert alert.source_url == f"{APP_ORIGIN}/incidents/signals/{signal.id}#"
    assert alert.extensions["vega_incident_link"] == f"{APP_ORIGIN}/incidents/list/{incident.id}"
    assert alert.extensions["vega_incident_display_id"] == incident.display_id


def test_hundred_incidents_with_shared_late_and_many_signals_make_exactly_hundred_cases(world: World) -> None:
    incidents = [world.vega.add_incident(f"Incident {index}", signals=2) for index in range(99)]
    big = world.vega.add_incident("Noisy incident", signals=300)
    shared = world.vega.signals[incidents[0].signal_ids[0]]
    world.vega.attach_signal(incidents[1], shared)
    world.cycle(12)
    world.vega.attach_signal(incidents[2])
    world.settle()
    assert len(world.secops.live_cases()) == 100
    assert not world.secops.duplicate_ticket_ids()
    # As many of the highest-ranked signals as SecOps groups into one case (30 here); the others stay in Vega.
    assert len(world.secops.case_of(big.id).alerts) == 30
    assert all("cluster" not in case.name.lower() for case in world.secops.live_cases())


def test_signals_are_ranked_escalated_then_severity_then_oldest(world: World) -> None:
    world.connector_params["max_alerts_in_case"] = "3"
    incident = world.vega.add_incident("Ranked", signals=0)
    low = world.vega.attach_signal(incident, severity="LOW")
    world.wait(1)
    high_newer = world.vega.attach_signal(incident, severity="HIGH")
    critical = world.vega.attach_signal(incident, severity="CRITICAL")
    escalated_low = world.vega.attach_signal(incident, severity="LOW", escalated=True)
    world.settle()
    case = world.secops.case_of(incident.id)
    names = [alert.ticket_id.rsplit(":", 1)[1] for alert in _signal_alerts(case)]
    assert names == [escalated_low.id, critical.id, high_newer.id]
    assert len(case.alerts) == 3
    assert low.id not in names


def test_a_late_signal_joins_the_same_case(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.settle()
    late = world.vega.attach_signal(incident)
    world.settle()
    case = world.secops.case_of(incident.id)
    assert [alert.ticket_id for alert in case.alerts][-1].endswith(late.id)
    assert len(_signal_alerts(case)) == 3 and len(case.alerts) == 3
    assert len(world.secops.live_cases()) == 1


def test_exactly_one_alert_per_incident_is_marked_as_its_first(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=4)
    world.settle()
    world.vega.attach_signal(incident)
    world.settle()
    case = world.secops.case_of(incident.id)
    marks = [alert.extensions["vega_first_signal_of_incident"] for alert in _signal_alerts(case)]
    assert marks.count("true") == 1 and len(marks) == 5
    assert len(case.alerts) == 5


def test_signals_past_the_limit_stay_in_vega_and_the_case_never_splits(world: World) -> None:
    incident = world.vega.add_incident("Noisy", signals=45)
    world.settle()
    for _ in range(5):
        world.vega.attach_signal(incident, severity="CRITICAL")
    world.settle()
    assert len(world.secops.cases_of(incident.id)) == 1
    case = world.secops.case_of(incident.id)
    assert len(case.alerts) == 30
    assert "This case shows 30 of the incident's 50 signals; the others are in Vega." in case.description


def test_a_full_case_costs_no_signal_lookups_when_the_incident_changes_again(world: World) -> None:
    incident = world.vega.add_incident("Noisy", signals=2128)
    world.settle()
    before = sum(1 for _at, operation in world.vega.calls if operation == "getAlerts")
    world.vega.attach_signal(incident)
    world.run_connector()
    after = sum(1 for _at, operation in world.vega.calls if operation == "getAlerts")
    assert after == before
    assert len(world.secops.case_of(incident.id).alerts) == 30


def test_a_signal_shared_by_two_incidents_is_an_alert_in_both_cases(world: World) -> None:
    first = world.vega.add_incident("First", signals=1)
    second = world.vega.add_incident("Second", signals=1)
    shared = world.vega.signals[first.signal_ids[0]]
    world.vega.attach_signal(second, shared)
    world.settle()
    assert any(alert.ticket_id.endswith(shared.id) for alert in world.secops.case_of(first.id).alerts)
    assert any(alert.ticket_id.endswith(shared.id) for alert in world.secops.case_of(second.id).alerts)
    assert not world.secops.duplicate_ticket_ids()
    other = [alert for alert in world.secops.case_of(second.id).alerts if alert.ticket_id.endswith(shared.id)][0]
    assert other.extensions["also_in"] == first.id


def test_a_signal_without_raw_events_still_has_one_event(world: World) -> None:
    incident = world.vega.add_incident("Quiet", signals=1)
    world.vega.signals[incident.signal_ids[0]].events = []
    world.settle()
    (alert,) = _signal_alerts(world.secops.case_of(incident.id))
    assert [event["event_type"] for event in alert.events] == ["Vega Alert"]


def test_raw_events_become_secops_events_with_entity_fields(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=1)
    world.vega.signals[incident.signal_ids[0]].events = [{"src_user": "a@example.com", "src_ip": "10.1.1.1"}] * 3
    world.settle()
    (alert,) = _signal_alerts(world.secops.case_of(incident.id))
    events = alert.events
    assert len(events) == 3
    assert events[0]["user"] == "a@example.com" and events[0]["ip"] == "10.1.1.1"
    assert events[0]["event_type"] == "Vega Alert Event"


def test_a_long_signal_list_cut_short_by_the_list_query_is_read_in_full(world: World) -> None:
    world.vega.nested_alerts_page = 5
    incident = world.vega.add_incident("Long list", signals=12)
    world.settle()
    assert len(world.secops.case_of(incident.id).alerts) == 12


def test_benign_incidents_stay_out_until_their_verdict_changes(world: World) -> None:
    incident = world.vega.add_incident("False alarm", signals=1, ai_verdict="BENIGN")
    world.settle()
    assert not world.secops.live_cases()
    world.vega.edit(incident, ai_verdict="MALICIOUS")
    world.settle()
    assert len(world.secops.cases_of(incident.id)) == 1


def test_a_case_stays_open_when_its_incident_turns_benign(world: World) -> None:
    incident = world.vega.add_incident("Turns benign", signals=1)
    world.settle()
    world.vega.edit(incident, ai_verdict="BENIGN")
    world.settle()
    case = world.secops.case_of(incident.id)
    assert case.is_open
    assert "Vega Verdict: Benign" in case.tags


def test_incidents_resolved_before_they_were_seen_are_not_ingested_by_default(world: World) -> None:
    incident = world.vega.add_incident("Already handled", signals=1)
    world.vega.resolve(incident, "BENIGN")
    world.settle()
    assert not world.secops.live_cases()


def test_no_new_alerts_for_a_resolved_incident_until_it_reopens(world: World) -> None:
    world.connector_params["incident_user_statuses"] = "OPEN,IN REVIEW,ON HOLD,RESOLVED"
    incident = world.vega.add_incident("Resolved", signals=1)
    world.settle()
    world.vega.resolve(incident, "MALICIOUS")
    world.settle()
    world.vega.attach_signal(incident)
    world.settle()
    assert len(world.secops.live_cases()) == 1
    assert len(world.secops.case_of(incident.id).alerts) == 1
    world.vega.reopen(incident)
    world.settle()
    assert len(world.secops.live_cases()) == 1
    assert len(world.secops.case_of(incident.id).alerts) == 2
    assert world.secops.case_of(incident.id).is_open


def test_the_connector_stays_within_the_alerts_secops_groups_into_one_case(world: World) -> None:
    world.secops.max_alerts_per_case = 20
    incident = world.vega.add_incident("Noisy", signals=45)
    world.settle()
    assert len(world.secops.cases_of(incident.id)) == 1
    assert len(world.secops.case_of(incident.id).alerts) == 20
    assert any("SecOps groups at most 20 alerts into one case" in line for line in world.logger.messages("info"))


def test_a_lower_max_alerts_in_case_is_the_customers_choice(world: World) -> None:
    world.connector_params["max_alerts_in_case"] = "5"
    incident = world.vega.add_incident("Noisy", signals=45)
    world.settle()
    case = world.secops.case_of(incident.id)
    assert len(case.alerts) == 5
    assert "This case shows 5 of the incident's 45 signals" in case.description


def test_an_incident_without_signals_gets_its_case_with_its_first_signal(world: World) -> None:
    incident = world.vega.add_incident("Empty so far", signals=0)
    world.settle()
    assert not world.secops.live_cases()
    world.vega.attach_signal(incident)
    world.settle()
    (alert,) = world.secops.case_of(incident.id).alerts
    assert alert.extensions["vega_first_signal_of_incident"] == "true"


def test_an_alerts_events_are_its_signals_raw_events_and_exactly_one_alert_is_marked_as_the_first(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.settle()
    first, second = world.secops.case_of(incident.id).alerts
    assert {event["event_type"] for alert in (first, second) for event in alert.events} == {"Vega Alert Event"}
    assert [alert.extensions["vega_first_signal_of_incident"] for alert in (first, second)].count("true") == 1


def test_the_connector_waits_while_secops_has_no_grouping_rule_for_vega(world: World) -> None:
    """Without the rule SecOps groups Vega alerts by shared entities, with the alerts of any product."""
    world.secops.grouping_rule = False
    incident = world.vega.add_incident("Account takeover", signals=3)
    world.cycle(3, job=False)
    assert not world.secops.cases
    assert any("no alert grouping rule for product Vega" in line for line in world.logger.messages("error"))
    # The job's first run creates the rule; the connector then sends everything it held back, once.
    world.settle()
    assert len(world.secops.cases_of(incident.id)) == 1 and len(world.secops.case_of(incident.id).alerts) == 3
    assert not world.secops.duplicate_ticket_ids()


def test_a_grouping_rule_that_cannot_be_read_does_not_hold_the_connector(world: World) -> None:
    world.secops.settings_api = False
    world.connector_params["grouping_verified"] = "true"
    world.secops.grouping_rule = False
    world.secops.max_alerts_per_case = 90
    world.secops.grouping_rule = True
    incident = world.vega.add_incident("Account takeover", signals=3)
    world.settle()
    assert len(world.secops.case_of(incident.id).alerts) == 3


class TestInvestigationHold:
    """For a connector that fetches COMPLETED and FAILED incidents only, as version 1.0 did by default."""

    @staticmethod
    def _hold(world: World) -> None:
        world.connector_params["incident_investigation_statuses"] = "COMPLETED,FAILED"

    def test_by_default_a_case_opens_at_once_and_gets_the_verdict_later(self, world: World) -> None:
        incident = world.vega.add_incident(
            "Slow one", signals=1, severity="LOW", investigation_status="INVESTIGATING", ai_verdict="NA", summary=""
        )
        world.cycle(2)
        case = world.secops.case_of(incident.id)
        assert case.name == "[Investigating] Slow one" and case.priority == 40
        assert not case.insights and "still investigating" in case.description
        world.vega.complete_investigation(incident, ai_verdict="MALICIOUS", summary="Stolen session token.")
        world.settle()
        case = world.secops.case_of(incident.id)
        assert case.name == "[Malicious] Slow one" and case.priority == 80
        assert len(case.insights) == 1 and "Vega Verdict: Malicious" in case.tags

    def test_an_incident_under_investigation_waits_for_its_result(self, world: World) -> None:
        self._hold(world)
        incident = world.vega.add_incident("Investigating", signals=1, investigation_status="INVESTIGATING")
        world.cycle(5)
        assert not world.secops.live_cases()
        world.vega.complete_investigation(incident)
        world.settle()
        assert len(world.secops.cases_of(incident.id)) == 1

    def test_a_critical_incident_is_never_held(self, world: World) -> None:
        self._hold(world)
        incident = world.vega.add_incident(
            "Ransomware", signals=1, severity="CRITICAL", investigation_status="INVESTIGATING"
        )
        world.cycle(1)
        assert len(world.secops.cases_of(incident.id)) == 1

    def test_a_stuck_investigation_holds_an_incident_back_for_fifteen_minutes_at_most(self, world: World) -> None:
        self._hold(world)
        incident = world.vega.add_incident("Stuck", signals=1, investigation_status="NEW")
        world.cycle(14)
        assert not world.secops.live_cases()
        world.cycle(4)
        assert len(world.secops.cases_of(incident.id)) == 1
        world.vega.complete_investigation(incident)
        world.settle()
        assert len(world.secops.cases_of(incident.id)) == 1
        assert not world.secops.duplicate_ticket_ids()

    def test_customers_who_fetch_every_investigation_status_get_incidents_at_once(self, world: World) -> None:
        world.connector_params["incident_investigation_statuses"] = "NEW,INVESTIGATING,COMPLETED,FAILED"
        incident = world.vega.add_incident("Investigating", signals=1, investigation_status="INVESTIGATING")
        world.cycle(1)
        assert len(world.secops.cases_of(incident.id)) == 1


def test_the_connector_test_run_shows_samples_and_saves_nothing(world: World) -> None:
    world.vega.add_incident("Account takeover", signals=3)
    alerts, summary = world.test_connector()
    assert "Successfully connected to Vega." in summary
    assert 1 <= len(alerts) <= 5
    assert not world.checkpoint()
    assert not world.secops.live_cases()


def test_where_the_secops_alert_limit_cannot_be_read_the_default_keeps_to_twenty_signals(world: World) -> None:
    world.secops.settings_api = False
    world.connector_params["grouping_verified"] = "true"
    incident = world.vega.add_incident("Noisy", signals=45)
    world.settle()
    assert len(world.secops.cases_of(incident.id)) == 1
    assert len(world.secops.case_of(incident.id).alerts) == 20
    assert any("cannot be read here" in line for line in world.logger.messages("info"))


def test_a_number_the_customer_sets_is_used_where_the_limit_cannot_be_read(world: World) -> None:
    world.secops.settings_api = False
    world.connector_params["grouping_verified"] = "true"
    world.connector_params["max_alerts_in_case"] = "28"
    incident = world.vega.add_incident("Noisy", signals=45)
    world.settle()
    assert len(world.secops.case_of(incident.id).alerts) == 28


def test_one_failed_read_of_the_limit_does_not_change_how_many_signals_a_case_gets(world: World) -> None:
    world.secops.max_alerts_per_case = 25
    first = world.vega.add_incident("First", signals=40)
    world.settle()
    assert len(world.secops.case_of(first.id).alerts) == 25
    world.secops.failing.add("alert_grouping_limit")
    second = world.vega.add_incident("Second", signals=40)
    world.settle()
    assert len(world.secops.cases_of(second.id)) == 1 and len(world.secops.case_of(second.id).alerts) == 25


def test_max_alerts_in_case_zero_of_an_earlier_build_is_read_as_one(world: World) -> None:
    world.connector_params["max_alerts_in_case"] = "0"
    incident = world.vega.add_incident("Account takeover", signals=4)
    world.settle()
    assert len(world.secops.case_of(incident.id).alerts) == 1
    assert any("is outside 1-90; using 1" in line for line in world.logger.messages("warn"))
