"""What the actions do with the values an operator types."""

from __future__ import annotations

import importlib
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from vega.tests.sim.modules import manager_module

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World


def _action(world: World, script: str, name: str, **params: object) -> object:
    cls = getattr(importlib.import_module(f"vega.actions.{script}"), name)
    action = cls.__new__(cls)
    action._soar_action = SimpleNamespace(current_alert=None, case=SimpleNamespace(alerts=[]), LOGGER=world.logger)
    action._api_client = manager_module.VegaManager(
        manager_module.VegaClientConfig(
            api_root="https://api.vega.io", access_key_id="key-id-1", access_key="secret-1"
        ),
        logger_instance=world.logger,
    )
    action._json_results, action._output_message, action._result_value = {}, "", True
    for key, value in params.items():
        setattr(action, key, value)
    return action


def test_get_incident_timeline_says_so_when_vega_has_no_such_incident(world: World) -> None:
    world.vega.add_incident("Known incident", signals=1)
    action = _action(world, "Get Incident Timeline", "GetIncidentTimeline", incident_id="INC-NOSUCH")
    asked_for: list[str] = []
    action._api_client.get_all_incident_timeline = lambda incident_id: asked_for.append(incident_id) or []
    with pytest.raises(ValueError, match="Vega has no incident INC-NOSUCH"):
        action._perform_action()
    assert asked_for == []


def test_get_incident_timeline_looks_up_an_incident_by_its_inc_id(world: World) -> None:
    incident = world.vega.add_incident("Known incident", signals=1)
    action = _action(world, "Get Incident Timeline", "GetIncidentTimeline", incident_id=incident.display_id)
    asked_for: list[str] = []
    action._api_client.get_all_incident_timeline = lambda incident_id: asked_for.append(incident_id) or []
    action._perform_action()
    assert asked_for == [incident.id]


def test_update_incident_sends_a_verdict_typed_with_spaces_as_the_enum_name(world: World) -> None:
    incident = world.vega.add_incident("To update", signals=1)
    action = _action(
        world,
        "Update Incident",
        "UpdateIncident",
        incident_ids_raw=incident.id,
        user_status="",
        severity="",
        verdict="true positive",
        reasoning="Confirmed with the user.",
        comment="",
        emails_raw="",
    )
    sent: list[SingleJson] = []
    action._api_client.update_incidents = lambda payload: sent.append(payload) or {}
    action._perform_action()
    assert sent[0]["verdict"] == {"value": "TRUE_POSITIVE", "reasoning": "Confirmed with the user."}
