"""Ping tells an administrator whether the access key of the integration instance reaches Vega."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from vega.actions.Ping import Ping
from vega.tests.sim.modules import constants, manager_module
from vega.tests.sim.vega import API_KEY, API_KEY_ID
from vega.tests.sim.world import API_ROOT

if TYPE_CHECKING:
    from vega.tests.sim.world import World


def _ping(world: World, access_key: str = API_KEY) -> Ping:
    action = Ping.__new__(Ping)
    action._soar_action = SimpleNamespace(LOGGER=world.logger)
    action._api_client = manager_module.VegaManager(
        manager_module.VegaClientConfig(api_root=API_ROOT, access_key_id=API_KEY_ID, access_key=access_key),
        logger_instance=world.logger,
    )
    return action


def test_ping_passes_with_the_access_key_of_the_instance(world: World) -> None:
    _ping(world)._perform_action()
    assert world.vega.logins == 1


def test_ping_fails_with_an_access_key_vega_does_not_know(world: World) -> None:
    with pytest.raises(manager_module.VegaUnauthorizedException):
        _ping(world, access_key="not-the-key")._perform_action()


def test_ping_takes_the_connection_settings_from_the_integration_instance(world: World) -> None:
    settings = {
        constants.PARAM_API_ROOT: API_ROOT,
        constants.PARAM_ACCESS_KEY_ID: API_KEY_ID,
        constants.PARAM_ACCESS_KEY: API_KEY,
        constants.PARAM_VERIFY_SSL: "true",
    }
    action = Ping.__new__(Ping)
    action._soar_action = SimpleNamespace(LOGGER=world.logger, get_configuration=lambda _name: settings)
    manager = action._init_api_clients()
    assert (manager.api_root, manager.access_key_id, manager.access_key) == (API_ROOT, API_KEY_ID, API_KEY)
