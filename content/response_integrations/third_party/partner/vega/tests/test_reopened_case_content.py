"""A case the job reopens gets its incident's title, tags and fields on the next run, without waiting for a change."""

from __future__ import annotations

from typing import TYPE_CHECKING

from vega.tests.sim.secops import OPEN

if TYPE_CHECKING:
    from vega.tests.sim.world import World


def test_a_case_reopened_from_vega_is_looked_at_again_on_the_next_run(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=1, ai_verdict="SUSPICIOUS")
    world.settle()
    case = world.secops.case_of(incident.id)
    world.secops.analyst_close(case, "Not Malicious", comment="expected travel")
    world.settle()
    world.vega.edit(incident, user_status="ON_HOLD")
    world.run_connector()
    job = world.run_job()
    assert case.status == OPEN
    # The pass that reopened the case wrote nothing else on it.
    assert case.name == "[Suspicious] Account takeover"
    assert str(case.id) in job.run.index["pending"], "the reopened case waits for a change before its title follows"
    world.run_job()
    assert case.name == "[Benign] Account takeover"
