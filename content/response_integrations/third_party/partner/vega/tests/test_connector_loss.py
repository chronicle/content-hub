"""Every incident and every late signal reaches SecOps, also through outages, filters and a full memory."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from vega.tests.sim.modules import ConnectorState, constants
from vega.tests.sim.vega import DAY_MS

if TYPE_CHECKING:
    from vega.tests.sim.world import World

MINUTE_MS = 60_000


@pytest.mark.parametrize("outage_minutes", [0, 40], ids=["no_outage", "40_minute_outage"])
def test_an_outage_of_the_signal_lookup_loses_no_incident(world: World, outage_minutes: int) -> None:
    """getAlerts fails while getIncidents works (they are different Vega services); incidents are 10 minutes apart."""
    now = world.vega.now_ms
    incidents = [
        world.vega.add_incident(f"Incident {index}", signals=1, created_ms=now - (30 - 10 * index) * MINUTE_MS)
        for index in range(3)
    ]
    if outage_minutes:
        world.vega.failing_operations["getAlerts"] = "internal error"
        world.cycle(outage_minutes, job=False)
        world.vega.failing_operations.clear()
    world.cycle(10, job=False)
    missing = [incident.name for incident in incidents if not world.secops.cases_of(incident.id)]
    assert not missing, f"never ingested after the outage ended: {missing}"


@pytest.mark.parametrize("age_hours", [2, 48], ids=["two_hours_old", "two_days_old"])
@pytest.mark.parametrize("severity", ["HIGH", "CRITICAL"])
def test_a_stuck_investigation_never_hides_an_incident(world: World, age_hours: int, severity: str) -> None:
    """'Critical incidents never wait, and no incident waits longer than 30 minutes' for one the backfill finds."""
    world.connector_params["backfill_days"] = "7"
    stuck = world.vega.add_incident(
        "Stuck investigation",
        signals=2,
        severity=severity,
        investigation_status="INVESTIGATING",
        created_ms=world.vega.now_ms - age_hours * 60 * MINUTE_MS,
    )
    world.cycle(45, job=False)
    assert len(world.secops.cases_of(stuck.id)) == 1


@pytest.mark.parametrize("waiting_count", [40, 60], ids=["40_waiting", "60_waiting"])
def test_every_overdue_investigation_gets_a_case(world: World, waiting_count: int) -> None:
    """Vega's AI is down for a few hours and incidents wait in NEW; the overdue query reads one page of 50."""
    now = world.vega.now_ms
    waiting = [
        world.vega.add_incident(
            f"Waiting {index}", signals=1, investigation_status="NEW", created_ms=now - (60 + index) * MINUTE_MS
        )
        for index in range(waiting_count)
    ]
    world.cycle(60, job=False)
    missing = [incident.name for incident in waiting if not world.secops.cases_of(incident.id)]
    assert not missing, f"{len(missing)} overdue incident(s) never got a case, e.g. {missing[:3]}"


@pytest.mark.parametrize("memory", [6000, 3], ids=["memory_not_full", "memory_full"])
def test_an_old_incident_that_starts_to_match_the_filters_gets_a_case(
    world: World, monkeypatch: pytest.MonkeyPatch, memory: int
) -> None:
    """A benign incident is left out; 'one whose verdict later changes gets a case then' (connector YAML)."""
    monkeypatch.setattr(ConnectorState.prune, "__defaults__", (memory, constants.CHECKPOINT_MAX_CHARS))
    benign = world.vega.add_incident("Benign at first", signals=1, ai_verdict="BENIGN")
    for index in range(6):
        world.wait(60)
        world.vega.add_incident(f"Incident {index}", signals=1)
        world.cycle(1, job=False)
    world.vega.edit(benign, ai_verdict="MALICIOUS")
    world.cycle(4, job=False)
    assert len(world.secops.cases_of(benign.id)) == 1


@pytest.mark.parametrize("memory", [6000, 10], ids=["memory_not_full", "memory_full"])
def test_a_backfill_larger_than_the_memory_ingests_every_incident(
    world: World, monkeypatch: pytest.MonkeyPatch, memory: int
) -> None:
    """An incident created early in the backfill window and changed late is read after the eviction horizon."""
    monkeypatch.setattr(ConnectorState.prune, "__defaults__", (memory, constants.CHECKPOINT_MAX_CHARS))
    world.connector_params.update({"backfill_days": "60", "python_timeout": "150"})
    now = world.vega.now_ms
    long_lived = world.vega.add_incident("Long lived", signals=1, created_ms=now - 50 * DAY_MS, updated_ms=now - 60_000)
    for index in range(45):
        world.vega.add_incident(f"Old {index}", signals=1, created_ms=now - (48 - index) * DAY_MS)
    world.cycle(40, job=False)
    assert len(world.secops.live_cases()) >= 45
    assert len(world.secops.cases_of(long_lived.id)) == 1, "the long-lived incident was treated as already delivered"


@pytest.mark.parametrize("events_outage", [False, True], ids=["events_served", "events_query_fails_once"])
def test_a_failed_events_query_does_not_cost_an_alert_its_events_for_good(world: World, events_outage: bool) -> None:
    """One failed getAlertsEvents call (the log query behind it times out) and the alert goes out without events.

    SecOps builds entities from events only, and the alert is never sent again.
    """
    if events_outage:
        world.vega.failing_operations["getAlertsEvents"] = "query timed out"
    incident = world.vega.add_incident("Account takeover", signals=1)
    world.cycle(1, job=False)
    world.vega.failing_operations.clear()
    world.cycle(5, job=False)
    cases = world.secops.cases_of(incident.id)
    events = [event for case in cases for alert in case.alerts for event in alert.events]
    assert not cases or any(event.get("user") == "user0@example.com" for event in events), (
        "the alert was sent without its raw event and is never repaired"
    )


@pytest.mark.parametrize("verdict", ["SUSPICIOUS", "BENIGN"], ids=["still_matches", "no_longer_matches"])
def test_a_late_signal_joins_the_case_of_an_open_incident_that_left_the_filter(world: World, verdict: str) -> None:
    """The case exists and the incident is still open; an AI re-run changes its verdict to one the filter leaves out."""
    incident = world.vega.add_incident("Account takeover", signals=1)
    world.settle()
    world.vega.edit(incident, ai_verdict=verdict)
    world.vega.attach_signal(incident)
    world.cycle(10, job=False)
    alerts = world.secops.case_of(incident.id).alerts
    assert len(alerts) == 2
