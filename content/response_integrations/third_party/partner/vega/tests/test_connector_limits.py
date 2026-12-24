"""The connector's time limit and the size and time of the events it builds."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from vega.core.alert_event_mapping import build_vega_alert_event_dict
from vega.core.AlertPackager import event_start_end
from vega.core.mapping import normalize_alert_event
from vega.tests.sim.modules import connector_module

if TYPE_CHECKING:
    from vega.tests.sim.world import World

SECOPS_EVENT_FIELD_LIMIT = 25_000


@pytest.mark.parametrize("timeout", ["180", "110"], ids=["180_seconds", "110_seconds"])
def test_a_short_but_valid_script_timeout_still_ingests(world: World, timeout: str) -> None:
    """30 to 3600 is accepted; at 110 or less the run budget is never above the 20 second per-incident reserve."""
    world.connector_params["python_timeout"] = timeout
    incident = world.vega.add_incident("Account takeover", signals=1)
    world.cycle(10, job=False)
    assert len(world.secops.cases_of(incident.id)) == 1, f"no case, and errors logged: {world.logger.messages('error')}"


def test_a_burst_reaches_secops_in_portions_and_completely(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(connector_module, "INGEST_MAX_ALERTS_PER_RUN", 20)
    incidents = [world.vega.add_incident(f"Burst {index}", signals=3) for index in range(60)]
    sizes = []
    for _run in range(12):
        sizes.append(len(world.run_connector()))
        world.cycle(1, connector=False, job=False)
    assert max(sizes) < 20 + 3
    assert sum(sizes) == 60 * 3
    assert not world.secops.duplicate_ticket_ids()
    assert all(len(world.secops.cases_of(incident.id)) == 1 for incident in incidents)


def test_no_event_field_is_longer_than_secops_keeps() -> None:
    signal = {"id": "0190a1b2-0000-7000-8000-000000000001", "name": "Port scan", "severity": "HIGH"}
    raw = {
        "observables": [
            {"type": "ip", "value": f"10.{index // 65536}.{index // 256 % 256}.{index % 256}"} for index in range(3000)
        ]
    }
    event = build_vega_alert_event_dict(signal, raw, 1_797_000_000_000, 1_797_000_000_000, 0)
    too_long = {key: len(str(value)) for key, value in event.items() if len(str(value)) > SECOPS_EVENT_FIELD_LIMIT}
    assert not too_long, f"fields above 25,000 characters: {too_long}"


def test_an_event_time_is_not_taken_from_an_unrelated_time_attribute() -> None:
    """Any key with 'time' in its name moves the event's StartTime/EndTime, e.g. a password age or a token expiry."""
    signal_created, signal_updated = 1_797_000_000_000, 1_797_000_060_000
    raw = normalize_alert_event({
        "user": "dana@example.com",
        "passwordLastSetTime": "2019-03-01T08:00:00Z",
        "tokenExpiryTime": "2031-01-01T00:00:00Z",
    })
    start, end = event_start_end(raw, signal_created, signal_updated)
    assert (start, end) == (signal_created, signal_updated), f"event window became {start}..{end}"
