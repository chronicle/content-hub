"""Limits, failures and recovery: nothing is sent twice, nothing is lost, and Vega's request budget is kept."""

from __future__ import annotations

import json
import random
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from vega.tests.sim.modules import ConnectorState, FeedPosition, constants, read_changes
from vega.tests.sim.vega import DAY_MS, iso
from vega.tests.sim.world import copies

if TYPE_CHECKING:
    import pytest
    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World


def _signal_alerts(case: object) -> object:
    return [alert for alert in case.alerts if ":signal:" in alert.ticket_id]


class TestRequestBudget:
    def test_both_scripts_together_stay_far_below_the_organization_limit(self, world: World) -> None:
        for index in range(60):
            world.vega.add_incident(f"Incident {index}", signals=12)
        world.cycle(30)
        assert len(world.secops.live_cases()) == 60
        assert (
            world.vega.busiest_minute() <= constants.CONNECTOR_REQUESTS_PER_MINUTE + constants.JOB_REQUESTS_PER_MINUTE
        )
        assert not world.logger.messages("error")

    def test_when_others_use_up_the_budget_the_scripts_wait_and_finish_later(self, world: World) -> None:
        incidents = [world.vega.add_incident(f"Incident {index}", signals=3) for index in range(5)]
        world.vega.rate_limit_per_minute = 4
        world.cycle(30)
        assert all(len(world.secops.cases_of(incident.id)) == 1 for incident in incidents)
        assert not world.secops.duplicate_ticket_ids()
        assert world.vega.busiest_minute() <= 4

    def test_a_refused_request_waits_as_long_as_vega_says(self, world: World) -> None:
        world.vega.add_incident("Account takeover", signals=1)
        world.vega.rate_limit_per_minute = 1
        before = world.vega.now_ms
        world.run_connector()
        waited = [line for line in world.logger.messages("warn") if "rate limit; waiting" in line]
        assert waited
        assert world.vega.now_ms - before >= 1000


class TestOutages:
    def test_a_thirty_minute_vega_outage_loses_and_duplicates_nothing(self, world: World) -> None:
        incident = world.vega.add_incident("Before", signals=2)
        world.settle()
        case = world.secops.case_of(incident.id)
        world.vega.outage = True
        during = world.vega.add_incident("During", signals=2)
        world.vega.attach_signal(incident)
        world.secops.analyst_comment(case, "Written during the outage")
        world.secops.analyst_assign(case, "u-omar")
        world.cycle(30)
        assert len(world.secops.live_cases()) == 1
        world.vega.outage = False
        world.settle()
        assert len(world.secops.cases_of(during.id)) == 1
        assert len(case.alerts) == 3
        assert incident.assignees == ["omar@example.com"]
        texts = [row["text"] for row in incident.comments]
        assert len(texts) == 1 and copies(texts, "SecOps", "Dana Levi", "Written during the outage")
        assert not world.secops.duplicate_ticket_ids()

    def test_a_run_that_starts_while_another_is_at_work_leaves_everything_to_it(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover", signals=1)
        world.settle()
        case = world.secops.case_of(incident.id)
        world.secops.analyst_assign(case, "u-omar")
        # A run that started a moment ago and has not finished.
        lease = ("Vega - Sync Cases_job-1", "vega_run_lease")
        world.secops.job_context[lease] = str(world.vega.now_ms + 60_000)
        saved = dict(world.secops.job_context)
        calls = len(world.secops.calls)
        world.run_job()
        assert world.secops.calls[calls:] == [] and world.secops.job_context == saved
        assert incident.assignees == []
        world.wait(61)
        world.run_job()
        assert incident.assignees == ["omar@example.com"]
        assert world.secops.job_context[lease] == "0"

    def test_a_run_that_crashed_does_not_block_the_next_ones_for_long(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover", signals=1)
        world.settle()
        case = world.secops.case_of(incident.id)
        lease = ("Vega - Sync Cases_job-1", "vega_run_lease")
        world.secops.job_context[lease] = str(world.vega.now_ms + 70_000)
        world.secops.analyst_assign(case, "u-omar")
        world.cycle(3)
        assert incident.assignees == ["omar@example.com"]

    def test_wrong_credentials_fail_the_run_without_moving_the_position(self, world: World) -> None:
        incident = world.vega.add_incident("Account takeover", signals=1)
        world.vega.reject_credentials = True
        world.cycle(3)
        assert not world.secops.live_cases()
        world.vega.reject_credentials = False
        world.settle()
        assert len(world.secops.cases_of(incident.id)) == 1


class TestPoisonRecords:
    def test_an_incident_vega_cannot_serve_does_not_block_the_ones_after_it(self, world: World) -> None:
        bad = world.vega.add_incident("Bad", signals=1)
        world.wait(1)
        good = world.vega.add_incident("Good", signals=1)
        world.vega.failing_operations["getAlerts"] = "internal error"
        world.cycle(2)
        assert not world.secops.live_cases()
        world.cycle(2)
        world.vega.failing_operations.clear()
        world.settle()
        assert len(world.secops.cases_of(good.id)) == 1
        assert not world.secops.duplicate_ticket_ids()
        world.vega.touch(bad)
        world.settle()
        assert len(world.secops.cases_of(bad.id)) == 1

    def test_a_case_secops_refuses_to_update_does_not_stop_the_others(self, world: World) -> None:
        first = world.vega.add_incident("First", signals=1)
        second = world.vega.add_incident("Second", signals=1)
        world.secops.failing.add("set_custom_fields")
        world.settle()
        assert world.secops.case_of(first.id).insights and world.secops.case_of(second.id).insights
        world.secops.failing.clear()
        world.cycle(8)
        for incident in (first, second):
            assert world.secops.custom_field(world.secops.case_of(incident.id), "Vega Verdict") == "Malicious"

    def test_an_update_vega_refuses_is_retried_and_other_cases_sync(self, world: World) -> None:
        refused = world.vega.add_incident("Refused", signals=1)
        fine = world.vega.add_incident("Fine", signals=1)
        world.settle()
        world.vega.refused_incident_ids.add(refused.id)
        world.secops.analyst_assign(world.secops.case_of(refused.id), "u-omar")
        world.secops.analyst_assign(world.secops.case_of(fine.id), "u-omar")
        world.settle()
        assert fine.assignees == ["omar@example.com"] and refused.assignees == []
        world.vega.refused_incident_ids.clear()
        world.secops.analyst_comment(world.secops.case_of(refused.id), "nudge")
        world.settle()
        assert refused.assignees == ["omar@example.com"]


class TestTimeLimits:
    def test_the_job_stops_at_its_time_budget_and_finishes_on_later_runs(self, world: World) -> None:
        incidents = [world.vega.add_incident(f"Incident {index}", signals=2) for index in range(180)]
        world.cycle(12, job=False)
        assert len(world.secops.live_cases()) == 180
        runs = 0
        while any(not case.insights for case in world.secops.live_cases()):
            start = world.vega.now_ms
            world.run_job()
            assert world.vega.now_ms - start <= (constants.JOB_TIME_BUDGET_SECONDS + 15) * 1000
            world.wait(60)
            runs += 1
            assert runs < 40
        assert runs > 1
        assert all(case.priority == 100 and len(case.custom_fields) == 5 for case in world.secops.live_cases())
        assert len({incident.id for incident in incidents}) == 180

    def test_cases_changed_in_the_same_millisecond_are_not_skipped_when_a_run_stops_between_them(
        self, world: World
    ) -> None:
        incidents = [world.vega.add_incident(f"Incident {index}", signals=1) for index in range(120)]
        world.cycle(6)
        cases = [world.secops.case_of(incident.id) for incident in incidents]
        for case in cases:
            world.secops.analyst_assign(case, "u-omar")
            case.updated_ms = world.vega.now_ms
        world.cycle(12)
        assert all(incident.assignees == ["omar@example.com"] for incident in incidents)

    def test_the_connector_stops_before_its_timeout_and_resumes_without_duplicates(self, world: World) -> None:
        for index in range(40):
            world.vega.add_incident(f"Incident {index}", signals=15)
        world.connector_params["python_timeout"] = "200"
        runs = 0
        while len(world.secops.live_cases()) < 40:
            start = world.vega.now_ms
            world.run_connector()
            assert world.vega.now_ms - start <= 200_000
            world.wait(30)
            runs += 1
            assert runs < 60
        assert runs > 1
        assert not world.secops.duplicate_ticket_ids()
        assert all(len(case.alerts) == 15 for case in world.secops.live_cases())


class TestOldIncidents:
    def test_an_incident_older_than_thirty_days_keeps_syncing(self, world: World) -> None:
        incident = world.vega.add_incident("Long running", signals=1)
        world.settle()
        case = world.secops.case_of(incident.id)
        world.wait(45 * 24 * 3600)
        world.vega.edit(incident, severity="LOW")
        world.settle()
        assert case.priority == 80
        world.secops.analyst_close(case, "Malicious")
        world.settle()
        assert incident.user_status == "RESOLVED"

    def test_the_backfill_reads_only_the_configured_days(self, world: World) -> None:
        old = world.vega.add_incident("Old", signals=1, created_ms=world.vega.now_ms - 5 * DAY_MS)
        recent = world.vega.add_incident("Recent", signals=1, created_ms=world.vega.now_ms - 3600_000)
        world.settle()
        assert len(world.secops.cases_of(recent.id)) == 1
        assert not world.secops.cases_of(old.id)


class TestConnectorMemory:
    def test_the_checkpoint_of_thousands_of_incidents_fits_a_secops_context_value(self) -> None:
        state = ConnectorState()
        rng = random.Random(1)
        for index in range(constants.CHECKPOINT_MAX_INCIDENTS + 500):
            incident_id = f"{index:08x}-0000-4000-8000-{rng.getrandbits(48):012x}"
            for signal in range(30):
                state.mark_sent(
                    incident_id, f"{signal:08x}-0000-4000-8000-{rng.getrandbits(48):012x}", iso(index * 1000)
                )
        assert state.prune() >= 500
        assert len(state.incidents) <= constants.CHECKPOINT_MAX_INCIDENTS
        assert len(json.dumps(state.dump())) < 2_600_000

    def test_an_incident_forgotten_to_save_space_gets_its_new_signal_and_no_old_one_twice(
        self, world: World, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ConnectorState.prune, "__defaults__", (3, constants.CHECKPOINT_MAX_CHARS))
        incidents = []
        for index in range(6):
            incidents.append(world.vega.add_incident(f"Incident {index}", signals=1))
            world.cycle(1)
        assert len(world.checkpoint()["incidents"]) == 3
        assert len(world.checkpoint()["forgotten"]) == 3
        world.vega.touch(incidents[1])
        world.settle()
        touched = world.secops.case_of(incidents[1].id)
        assert len(touched.alerts) == 1
        world.vega.attach_signal(incidents[0])
        world.settle()
        assert not world.secops.duplicate_ticket_ids()
        assert len(world.secops.cases_of(incidents[0].id)) == 1
        grown = world.secops.case_of(incidents[0].id)
        assert len(grown.alerts) == 2


class TestChangeFeed:
    def test_a_burst_with_one_timestamp_larger_than_a_page_is_read_completely(self, world: World) -> None:
        for index in range(130):
            world.vega.add_incident(f"Burst {index}", signals=1)
        world.cycle(15)
        assert len(world.secops.live_cases()) == 130
        assert not world.secops.duplicate_ticket_ids()

    def test_no_incident_is_skipped_while_incidents_change_between_pages(self) -> None:
        """Random histories: incidents keep changing while the feed is read page by page, across interrupted runs."""
        for seed in range(400):
            rng = random.Random(seed)
            clock = [3_000]
            rows = {f"i{index}": rng.choice([1_000, 1_000, 2_000, 3_000]) for index in range(rng.randint(1, 40))}
            last_change = dict(rows)
            seen: dict[str, int] = {}

            def fetch(updated_from: str, offset: int, limit: int) -> list[SingleJson]:
                page = _quiet(rows, updated_from, offset, limit)
                # Between two page requests Vega commits a change: one incident, or a bulk change that
                # gives many incidents the same new lastUpdated, as one statement does.
                if rng.random() < 0.6:
                    clock[0] += rng.choice([1, 5])
                    for key in rng.sample(sorted(rows), k=min(len(rows), rng.choice([1, 1, 2, 9]))):
                        rows[key] = clock[0]
                        last_change[key] = clock[0]
                return page

            position = FeedPosition(_time(0), 0)
            for _run in range(60):
                budget = rng.randint(1, 15)
                for incident, after in read_changes(fetch, position, page_size=rng.choice([2, 3, 5])):
                    seen[incident["id"]] = max(seen.get(incident["id"], 0), _seconds(incident["lastUpdated"]))
                    position = after
                    budget -= 1
                    if budget <= 0:
                        break
            # Changes have stopped: a few more complete reads must leave nothing behind.
            for _run in range(3):
                for incident, after in read_changes(lambda *args: _quiet(rows, *args), position, page_size=3):
                    seen[incident["id"]] = max(seen.get(incident["id"], 0), _seconds(incident["lastUpdated"]))
                    position = after
            missing = {key: ts for key, ts in last_change.items() if seen.get(key, 0) < ts}
            assert not missing, f"seed {seed}: never read the latest change of {missing}"


def _time(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def _seconds(time: str) -> int:
    return int(datetime.fromisoformat(time).timestamp())


def _quiet(rows: SingleJson, updated_from: str, offset: int, limit: int) -> list[SingleJson]:
    ordered = sorted((ts, key) for key, ts in rows.items() if ts >= _seconds(updated_from))
    return [{"id": key, "lastUpdated": _time(ts)} for ts, key in ordered[offset : offset + limit]]
