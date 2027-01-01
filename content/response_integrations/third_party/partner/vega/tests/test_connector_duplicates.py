"""The connector never sends a signal twice and never opens a second case for an incident."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from vega.tests.sim.modules import constants
from vega.tests.sim.vega import _error, iso

if TYPE_CHECKING:
    from vega.tests.sim.world import World

CONTEXT_KEY = ("connector-1", constants.CHECKPOINT_PROPERTY_KEY)


def _signal_ids_in_secops(world: World) -> list[str]:
    return [alert.ticket_id.rsplit(":", 1)[1] for case in world.secops.cases.values() for alert in case.alerts]


def _tickets_in_secops(world: World, *, signals: bool) -> list[str]:
    tickets = [alert.ticket_id for case in world.secops.cases.values() for alert in case.alerts]
    return [ticket for ticket in tickets if (":signal:" in ticket) == signals]


# ---------------------------------------------------------------- upgrade from 1.0


def _version_one_alerts(world: World, incident: object) -> None:
    """The alerts 1.0 (the only version on Content Hub main) sent for one incident.

    An incident alert (ticket ``Vega:<incident id>``, grouping
    ``Vega:incident:<id>``) and each signal as ``Vega:<alert id>`` grouped by
    ``Vega:incident:<id>:related:cluster:1``.
    """
    infos = [
        SimpleNamespace(
            name=f"Vega Incident - {incident.display_id} - {incident.name}",
            rule_generator=f"Vega Incident - {incident.display_id} - {incident.name}",
            ticket_id=f"Vega:{incident.id}",
            source_grouping_identifier=f"Vega:incident:{incident.id}",
            environment="Default Environment",
            priority=80,
            description="",
            extensions={},
            events=[],
        )
    ]
    for signal_id in incident.signal_ids:
        infos.append(
            SimpleNamespace(
                name=f"Vega Alert - {world.vega.signals[signal_id].display_id}",
                rule_generator=f"Vega Alert - {world.vega.signals[signal_id].display_id}",
                ticket_id=f"Vega:{signal_id}",
                source_grouping_identifier=f"Vega:incident:{incident.id}:related:cluster:1",
                environment="Default Environment",
                priority=60,
                description="",
                extensions={},
                events=[],
            )
        )
    world.secops.ingest(infos)


def _version_one_install(world: World, incident: object) -> None:
    """What 1.0 left behind for one incident. Its checkpoint kept ``incident:<id>`` and the PLAIN alert id of
    each signal (upstream/main core/case_emission.py: _append_related_alert marks ``identifier``)."""
    _version_one_alerts(world, incident)
    legacy = {
        "ingested_ids": [f"incident:{incident.id}", *incident.signal_ids],
        "watermark": iso(world.vega.now_ms)[:19] + "Z",
        "origin_from": iso(world.vega.now_ms - 86_400_000)[:19] + "Z",
        "incomplete": False,
        "query_mode": "updated",
    }
    world.secops.connector_context[CONTEXT_KEY] = json.dumps(legacy)


def _version_one_run_after_a_rollback(world: World, incident: object) -> None:
    """1.0 ingests one incident on top of the checkpoint this version saved.

    1.0 copies the saved checkpoint as it is (upstream/main
    core/IngestionPipeline.py: ``state = dict(checkpoint)``), so this
    version's keys stay, and it moves only its own id list and watermark.
    """
    _version_one_alerts(world, incident)
    checkpoint = world.checkpoint()
    checkpoint["ingested_ids"] += [f"incident:{incident.id}", *incident.signal_ids]
    checkpoint["watermark"] = iso(world.vega.now_ms)[:19] + "Z"
    world.secops.connector_context[CONTEXT_KEY] = json.dumps(checkpoint)


def test_upgrading_from_version_one_sends_no_signal_a_second_time(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=3)
    _version_one_install(world, incident)
    assert sorted(_signal_ids_in_secops(world)) == sorted([incident.id, *incident.signal_ids])
    world.wait(120)
    world.vega.edit(incident, severity="CRITICAL")
    world.cycle(4, job=False)
    sent_twice = sorted(
        signal_id for signal_id in incident.signal_ids if _signal_ids_in_secops(world).count(signal_id) > 1
    )
    assert not sent_twice, f"{len(sent_twice)} of 3 signals that 1.0 had already sent were sent again"


def test_upgrading_again_after_a_rollback_sends_nothing_version_one_ingested_meanwhile(world: World) -> None:
    before = world.vega.add_incident("Before the upgrade", signals=2)
    _version_one_install(world, before)
    world.cycle(3, job=False)
    world.wait(600)
    meanwhile = world.vega.add_incident("While rolled back", signals=2)
    _version_one_run_after_a_rollback(world, meanwhile)
    world.wait(600)
    late = world.vega.add_signal("Joined after the second upgrade")
    meanwhile.signal_ids.append(late.id)
    world.vega.touch(meanwhile)
    world.cycle(4, job=False)
    sent = _signal_ids_in_secops(world)
    twice = sorted({signal_id for signal_id in sent if sent.count(signal_id) > 1})
    assert not twice, f"{len(twice)} alert(s) that 1.0 sent during the rollback were sent again"
    assert sent.count(late.id) == 1, "a signal that joined after the second upgrade never reached its case"


# ---------------------------------------------------------------- upgrade with a trimmed id list


@pytest.mark.parametrize("trimmed", [False, True], ids=["list_not_trimmed", "list_trimmed"])
def test_upgrading_with_a_trimmed_legacy_id_list_sends_nothing_twice(world: World, trimmed: bool) -> None:
    """The earlier version kept only the newest 5000 ids, so an older incident is no longer in its list."""
    old = world.vega.add_incident("Open for weeks", signals=3)
    world.wait(60)
    recent = world.vega.add_incident("Recent", signals=2)
    world.settle()
    ingested = []
    for incident in [recent] if trimmed else [old, recent]:
        ingested += [f"{incident.id}:{signal_id}" for signal_id in incident.signal_ids] + [f"incident:{incident.id}"]
    if trimmed:
        # A list that was cut is full: 5,000 ids, the oldest of them newer than the incident that was dropped.
        ingested = [f"incident:{world.vega._new_id()}" for _ in range(5000 - len(ingested))] + ingested
    legacy = {
        "ingested_ids": ingested,
        "watermark": iso(world.vega.now_ms)[:19] + "Z",
        "origin_from": world.checkpoint()["origin_from"],
        "incomplete": False,
        "query_mode": "updated",
    }
    world.secops.connector_context[CONTEXT_KEY] = json.dumps(legacy)
    world.wait(120)
    world.vega.edit(old, severity="CRITICAL")
    world.cycle(4, job=False)
    assert not world.secops.duplicate_ticket_ids()


# ---------------------------------------------------------------- merged before the connector saw the sources


@pytest.mark.parametrize(
    "statuses",
    ["OPEN,IN REVIEW,ON HOLD", "OPEN,IN REVIEW,ON HOLD,RESOLVED", ""],
    ids=["new_default", "default_of_every_earlier_version", "empty_means_all"],
)
def test_incidents_merged_before_the_connector_saw_them_become_one_case(world: World, statuses: str) -> None:
    """Two fresh incidents are merged while the investigation hold still keeps them out of SecOps.

    ``OPEN,IN REVIEW,ON HOLD,RESOLVED`` is the default of version 1.0, which an
    upgraded connector instance keeps. All four options, like an empty value,
    resolve to "no status filter", and that lets MERGED incidents through.
    """
    world.connector_params["incident_user_statuses"] = statuses
    world.connector_params["incident_investigation_statuses"] = "COMPLETED,FAILED"
    first = world.vega.add_incident("Okta takeover", signals=2, investigation_status="INVESTIGATING")
    second = world.vega.add_incident("Mailbox rule", signals=2, investigation_status="INVESTIGATING")
    world.cycle(2)
    assert not world.secops.live_cases()
    merged = world.vega.merge([first, second], name="One actor")
    world.cycle(3)
    world.vega.complete_investigation(merged, ai_verdict="MALICIOUS")
    world.settle()
    assert len(_tickets_in_secops(world, signals=True)) == 4 and len(world.secops.live_cases()) == 1
    assert _tickets_in_secops(world, signals=False) == []
    # The merged-away incidents keep their unfinished investigation; half an hour later they are "overdue".
    world.cycle(40)
    sent = _tickets_in_secops(world, signals=True)
    assert len(sent) == len(set(sent)) == 4, f"{len(sent)} alerts for 4 signals"
    assert _tickets_in_secops(world, signals=False) == []
    assert len(world.secops.live_cases()) == 1, f"{len(world.secops.live_cases())} cases for one live incident"


# ---------------------------------------------------------------- a failed full-list lookup breaks the case limit


@pytest.mark.parametrize("lookup_fails", [False, True], ids=["lookup_works", "lookup_fails_once"])
def test_a_failed_full_signal_list_lookup_does_not_exceed_max_alerts_in_case(world: World, lookup_fails: bool) -> None:
    """The list query returns part of a long signal list; the by-id lookup that completes it swallows every error."""
    world.connector_params["max_alerts_in_case"] = "4"
    # Room for the four signals and the incident alert, and for nothing more.
    world.secops.max_alerts_per_case = 5
    world.vega.nested_alerts_page = 5
    incident = world.vega.add_incident("Large", signals=8)
    for signal_id in incident.signal_ids[5:]:
        world.vega.signals[signal_id].severity = "CRITICAL"
    world.cycle(2, job=False)
    assert len([alert for alert in world.secops.case_of(incident.id).alerts if ":signal:" in alert.ticket_id]) == 4
    if lookup_fails:
        real = world.vega._getIncidents
        world.vega._getIncidents = lambda query, variables: (
            _error("Internal server error", error_code_name="INTERNAL_SERVER_ERROR")
            if variables.get("incidentIds") or variables.get("vegaIncidentIds")
            else real(query, variables)
        )
    world.wait(60)
    world.vega.edit(incident, severity="CRITICAL")
    world.cycle(1, job=False)
    alerts = [alert for case in world.secops.cases.values() for alert in case.alerts if ":signal:" in alert.ticket_id]
    assert len(alerts) == 4, f"{len(alerts)} signal alerts sent for a limit of 4"
    assert len(world.secops.cases_of(incident.id)) == 1
