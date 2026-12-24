"""One Vega login serves every script of the integration until the session nears its end.

SecOps starts each connector, job and action run as a new process. Vega's session lasts ten minutes.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from vega.tests.sim.modules import manager_module, session_module
from vega.tests.sim.vega import API_KEY, API_KEY_ID
from vega.tests.sim.world import API_ROOT

if TYPE_CHECKING:
    from vega.tests.sim.world import World

# The modules the simulation wires up: the source, or the built package when the tests run against it.
SessionCache = session_module.SessionCache
VegaClientConfig, VegaManager = manager_module.VegaClientConfig, manager_module.VegaManager


def _stored(world: World) -> list[str]:
    return [value for (identifier, _key), value in world.secops.global_context.items() if identifier == "Vega"]


def test_an_hour_of_connector_and_job_runs_logs_in_once_per_session(world: World) -> None:
    world.vega.add_incident("Account takeover", signals=2)
    world.cycle(60)
    # Without the cache: one login per run, 120 in the hour.
    assert world.vega.logins <= 8, world.vega.logins
    assert not world.job_failures


def test_the_session_is_stored_encrypted(world: World) -> None:
    world.cycle(1)
    (value,) = _stored(world)
    assert set(world.vega.sessions) and not any(token in value for token in world.vega.sessions)
    assert API_KEY not in value and API_KEY_ID not in value


def test_a_session_vega_ended_is_replaced_and_no_script_tries_it_again(world: World) -> None:
    world.cycle(2)
    before = world.vega.logins
    world.vega.revoke_sessions()
    world.cycle(1)
    assert world.vega.logins == before + 1
    assert not world.job_failures
    world.cycle(2)
    assert world.vega.logins == before + 1


def test_a_revoked_key_fails_the_run_and_leaves_no_session_behind(world: World) -> None:
    world.cycle(2)
    world.vega.revoke_sessions()
    world.vega.reject_credentials = True
    world.run_job()
    assert world.job_failures
    assert not any(_stored(world)), "a refused session must not be offered to the next run"


def test_a_new_key_does_not_use_the_session_of_the_old_one(world: World) -> None:
    world.cycle(1)
    other = SessionCache(world.secops_soar(), API_ROOT, API_KEY_ID, "another-secret")
    assert other.get() == ""


def test_a_run_longer_than_a_session_renews_it_before_vega_refuses_it(world: World) -> None:
    manager = VegaManager(VegaClientConfig(API_ROOT, API_KEY_ID, API_KEY), soar=world.secops_soar())
    manager.get_alerts({"limit": 1, "offset": 0}, max_records=1)
    world.wait(590)
    manager.get_alerts({"limit": 1, "offset": 0}, max_records=1)
    # The second request went out with a new session, not with the old one that Vega would have refused.
    assert world.vega.logins == 2


def test_a_connection_test_checks_the_key_even_with_a_session_at_hand(world: World) -> None:
    world.cycle(1)
    world.vega.reject_credentials = True
    # A test that went by the stored session would pass: the session is still valid.
    with pytest.raises(Exception):
        VegaManager(VegaClientConfig(API_ROOT, API_KEY_ID, API_KEY), soar=world.secops_soar()).test_connection()


def test_a_script_without_context_storage_still_connects(world: World) -> None:
    class Bare:
        LOGGER = None

    manager = VegaManager(VegaClientConfig(API_ROOT, API_KEY_ID, API_KEY), soar=Bare())
    manager.get_alerts({"limit": 1, "offset": 0}, max_records=1)
    assert world.vega.logins == 1


def test_an_unreadable_stored_value_means_a_login(world: World) -> None:
    world.cycle(1)
    for key in [key for key in world.secops.global_context if key[0] == "Vega"]:
        world.secops.global_context[key] = json.dumps({"n": "AAAA", "c": "broken"})
    before = world.vega.logins
    world.run_job()
    assert world.vega.logins == before + 1 and not world.job_failures
