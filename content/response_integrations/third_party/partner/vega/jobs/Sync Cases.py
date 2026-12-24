"""Sync Cases: keep each Vega incident and its SecOps case in step, in both directions."""

from __future__ import annotations

import json
import time
import uuid
from typing import TYPE_CHECKING, Any

from soar_sdk.SiemplifyUtils import unix_now
from TIPCommon.base.job.base_sync_job import BaseSyncJob
from TIPCommon.base.job.job_case import JobCase
from TIPCommon.data_models import CaseDataStatus

from ..core import constants
from ..core.connection import resolve_connection
from ..core.exceptions import (
    ClosedFirst,
    Later,
    OwedWrites,
    VegaDeadlineException,
    VegaRateLimitException,
    VegaUnavailableException,
)
from ..core.job_case import sync_case
from ..core.job_discovery import (
    adopt_earlier_cases,
    discover_vega_changes,
    modified_cases,
    sweep_comments,
    sweep_tags,
    tell_orphans,
)
from ..core.job_run import (
    GONE,
    MERGED,
    OWED_WRITE_ATTEMPTS,
    PROBE_LIMIT,
    READ_FAILURES,
    STOP_ERRORS,
    UNKNOWN,
    SyncRun,
    has_vega_tag,
    incident_ids_of_case,
)
from ..core.job_setup import prepare_secops
from ..core.VegaManager import VegaClientConfig, VegaManager

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


# Cases read from SecOps and synced as one group, so a run that ends early has still finished whole cases.
_CHUNK = 10
_WAIT_RETRY_MINUTES = 2
_LEASE_KEY = "vega_run_lease"
# The longest a run can go on after its time budget: one request to Vega or SecOps that started just inside it.
_LEASE_MARGIN_SECONDS = 100


def _alternate(first: list[str], second: list[str]) -> list[str]:
    """Both lists in turn, so neither a backlog of Vega changes nor one of SecOps changes holds up the other."""
    merged: list[str] = []
    for index in range(max(len(first), len(second))):
        merged.extend(group[index] for group in (first, second) if index < len(group))
    return list(dict.fromkeys(merged))


class SyncAlerts(BaseSyncJob[VegaManager]):
    """Maintain the SecOps case of every Vega incident and sync analyst changes both ways."""

    def __init__(self) -> None:
        super().__init__(
            job_name=constants.SYNC_ALERTS_SCRIPT_NAME,
            context_identifier=constants.SYNC_ALERTS_IDENTIFIER,
            tags_identifiers=[constants.SYNC_ALERTS_TAG],
        )
        self.sync_limit = constants.CASES_SYNC_LIMIT
        self.manager: VegaManager | None = None
        self._clock = time.monotonic
        self.run: SyncRun | None = None
        self._holds_lease = False
        self._lease_owner = ""

    def _extract_product_ids_from_case(self, job_case: JobCase) -> list[str]:
        return incident_ids_of_case(job_case)

    def _earlier_cases(self) -> SingleJson:
        """The open cases as the job last saved them in the form every version reads: case id to incident ids."""
        raw = self.soar_job.get_job_context_property(self.name_id, self.context_identifier)
        return json.loads(raw) if raw else {}

    def _take_lease(self) -> bool:
        """Mark this run as the one at work. False when an earlier run has not finished.

        The job is scheduled every minute. Two runs working on the same case
        at once would each post the same insight and the same comments.
        """
        now = int(self._cached_unix_now)
        until, _owner = self._read_lease()
        if until > now:
            return False
        self._lease_owner = uuid.uuid4().hex[:12]
        until = now + (constants.JOB_TIME_BUDGET_SECONDS + _LEASE_MARGIN_SECONDS) * 1000
        self._write_lease(f"{until}:{self._lease_owner}")
        self._holds_lease = True
        return True

    def _read_lease(self) -> tuple[int, str]:
        """Until when the lease runs (epoch ms) and which run holds it."""
        raw = str(self.soar_job.get_job_context_property(self.name_id, _LEASE_KEY) or "")
        until, _, owner = raw.partition(":")
        try:
            return int(until or 0), owner
        except ValueError:
            return 0, ""

    def _lost_lease(self) -> bool:
        """True when another run holds the lease now. A lease that cannot be read is taken as still this run's."""
        try:
            return self._read_lease()[1] != self._lease_owner
        except Exception as exc:
            self.logger.warn(f"Unable to read the job's run lease; this run saves what it did: {exc}")
            return False

    def _write_lease(self, value: str) -> None:
        self.soar_job.set_job_context_property(identifier=self.name_id, property_key=_LEASE_KEY, property_value=value)

    def _finalize_job(self) -> None:
        if not self._holds_lease:
            # Another run is at work and owns the saved state: leave it untouched.
            return
        if self._lost_lease():
            # This run outlived its lease and a later run took over: what that run saves is newer.
            self.logger.warn("This run took longer than a run may; a later run is at work and nothing is saved here.")
            return
        saved = False
        if self.run is not None and self.run.index:
            try:
                self.run.save_index()
                self.processed_items = self.run.processed_items
                saved = True
            except Exception as exc:
                self.logger.error(f"Unable to save the job's case index: {exc}")
        try:
            # BaseSyncJob writes the case list and the watermark it has, also when the run ended before it had any.
            if saved and self.current_run_latest_timestamp_ms > 0:
                super()._finalize_job()
        finally:
            try:
                self._write_lease("0")
            except Exception as exc:
                self.logger.warn(f"Unable to release the job's run lease; it ends by itself in a few minutes: {exc}")

    def _perform_job(self) -> None:
        try:
            self._cached_unix_now = unix_now()
            if not self._take_lease():
                self.logger.info("The previous run of this job is still at work; this run leaves everything to it.")
                self.job_completed_successfully = True
                return
            deadline = self._clock() + constants.JOB_TIME_BUDGET_SECONDS
            self.manager.deadline = deadline
            self.last_run_time = self.get_last_run_time()
            self.current_run_latest_timestamp_ms = self.last_run_time
            self.sorted_modified_ids = []
            run = self.run = SyncRun(
                soar=self.soar_job,
                vega=self.manager,
                log=self.logger,
                params=self.params,
                name_id=self.name_id,
                now_ms=int(self._cached_unix_now),
                last_run_time=int(self.last_run_time),
                deadline=deadline,
                clock=self._clock,
                earlier_cases=self._earlier_cases,
            )
            run.load_index()
            prepare_secops(run)
            try:
                discover_vega_changes(run)
                adopt_earlier_cases(run)
            except (VegaDeadlineException, VegaRateLimitException) as exc:
                self.logger.info(f"Reading Vega changes stopped early and continues next run: {exc}")
            try:
                # Before the cases are synced, not in whatever time is left: a run that ends at its time limit
                # every time would otherwise never look for new Vega comments.
                sweep_comments(run)
            except STOP_ERRORS:
                pass
            except Exception as exc:
                self.logger.warn(f"Unable to check Vega incidents for new comments: {exc}")
            try:
                sweep_tags(run)
            except Exception as exc:
                self.logger.warn(f"Unable to check the open cases for changed tags: {exc}")
            modified = modified_cases(run)
            queue, settled, modified_times = self._plan(modified)
            batch = queue[: self.sync_limit]
            # Closed cases that wait for their turn do not count as work that is still ahead of them.
            run.backlog = len(queue) - run.closed_first_waiting > self.sync_limit
            run.fresh_closed = set()
            self.logger.info(f"{len(queue)} case(s) to look at, {len(batch)} in this run.")
            run.requeued = set()
            stopped = False
            for start in range(0, len(batch), _CHUNK):
                if stopped or run.out_of_time():
                    self.logger.info("Time limit of this run reached; the remaining cases sync on the next run.")
                    break
                stopped = self._sync_chunk(batch[start : start + _CHUNK], modified_times)
            run.index["pending"] = [
                case_id
                for case_id in run.index["pending"]
                if case_id not in run.done or case_id in run.requeued or run.is_parked(case_id)
            ]
            self._set_watermark(modified, (run.done | settled) - run.requeued)
            if not stopped and not run.out_of_time():
                try:
                    tell_orphans(run)
                except STOP_ERRORS:
                    pass
                except Exception as exc:
                    self.logger.warn(f"Unable to tell Vega incidents that their case was merged away: {exc}")
            self.job_completed_successfully = True
        finally:
            self._finalize_job()

    def _init_api_clients(self) -> None:
        api_root, key_id, key, verify = self._connection()
        self.manager = VegaManager(
            VegaClientConfig(
                api_root=api_root,
                access_key_id=key_id,
                access_key=key,
                verify_ssl=verify,
                requests_per_minute=constants.JOB_REQUESTS_PER_MINUTE,
            ),
            logger_instance=self.logger,
            soar=self.soar_job,
        )

    def _connection(self) -> tuple[str, str, str, bool]:
        """API Root, Access Key ID, Access Key and Verify SSL: the job's own, or the Vega integration instance's."""
        connection = resolve_connection(
            self.soar_job,
            {
                constants.PARAM_API_ROOT: getattr(self.params, "api_root", ""),
                constants.PARAM_ACCESS_KEY_ID: getattr(self.params, "access_key_id", ""),
                constants.PARAM_ACCESS_KEY: getattr(self.params, "access_key", ""),
                constants.PARAM_VERIFY_SSL: getattr(self.params, "verify_ssl", True),
            },
            str(getattr(self.params, "environment_name", "") or ""),
            "job",
        )
        if connection.source == "instance":
            self.logger.info("The job connects to Vega with the Access Key of the Vega integration instance.")
        return connection.api_root, connection.access_key_id, connection.access_key, connection.verify_ssl

    def _validate_params(self) -> None:
        return None

    def get_last_run_time(self) -> int:
        """Start of the SecOps case window: the saved watermark, or Max Hours Backwards on the first run.

        The saved watermark is used however old it is. After an outage or a
        pause longer than Max Hours Backwards, the changes analysts made in
        the meantime are still picked up.
        """
        raw = self.soar_job.get_job_context_property(self.name_id, self.soar_job.TIMESTAMP_KEY)
        try:
            last_ms = int(raw or 0)
        except (TypeError, ValueError):
            last_ms = 0
        if last_ms > 0:
            return last_ms
        try:
            hours = max(int(getattr(self.params, "max_hours_backwards", 0) or 0), 0)
        except (TypeError, ValueError):
            hours = 0
        return int(unix_now()) - hours * 3_600_000

    # BaseSyncJob declares these abstract; this job drives the cycle itself in _perform_job.
    def map_product_data_to_case(self, job_case: JobCase) -> None:
        return None

    def is_alert_and_product_closed(self, job_case: JobCase, product: Any) -> bool:
        return False

    def _plan(self, modified: list[tuple[str, int, bool]]) -> tuple[list[str], set[str], dict[str, int]]:
        """Which cases this run looks at, and which modified cases need nothing.

        A modified case is looked at when the job tracks it or it carries the
        Vega tag. The tag comes from a rule the customer configures, and a
        missing rule must not leave Vega cases without sync. So until the
        first new case arrives with the tag already on it, which shows that
        the rule works, a case with neither is opened once to see whether it
        holds Vega alerts. After that such cases are other products' cases
        and are left alone, unless they are older than this job: a case that
        an earlier version created got no tag from a rule added later, and
        is found this way when an analyst or a late signal changes it.
        """
        cases = self.run.index["cases"]
        pending = list(self.run.index["pending"])
        waiting = set(pending)
        probed = set(self.run.index["probed"])
        probing = not self.run.index.get("tag_rule_works")
        older_to = int(self.run.index.get("older_to") or 0)
        settled: set[str] = set()
        modified_times: dict[str, int] = {}
        changed: list[str] = []
        probes = 0
        for case_id, modified_ms, tagged in modified:
            modified_times[case_id] = modified_ms
            if case_id in waiting and not self.run.is_parked(case_id):
                continue
            if int((cases.get(case_id) or {}).get("w") or 0) == modified_ms:
                # Already synced at this exact modification time.
                settled.add(case_id)
            elif case_id in cases or tagged:
                changed.append(case_id)
            elif case_id in probed or not (probing or (case_id.isdigit() and int(case_id) <= older_to)):
                settled.add(case_id)
            elif probes < PROBE_LIMIT:
                probes += 1
                changed.append(case_id)
        due = [case_id for case_id in pending if self.run.is_due(case_id) and case_id not in changed]
        retry = self.run.index["retry"]
        # Closed cases seen for the first time come last, the oldest first: the case an alert was closed out
        # of is older than the case SecOps made for that alert.
        last = sorted(
            (case_id for case_id in due if (retry.get(case_id) or {}).get("cw")),
            key=lambda item: int(item) if item.isdigit() else 0,
        )
        first = [case_id for case_id in due if case_id not in last]
        self.run.closed_first_waiting = len(last)
        return [*_alternate(first, changed), *last], settled, modified_times

    def _sync_chunk(self, case_ids: list[str], modified_times: dict[str, int]) -> bool:
        """Read a few cases, read their Vega incidents in one go, sync each. True when the run must stop."""
        job_cases = self._prepare_cases(case_ids, modified_times)
        if not job_cases:
            return False
        try:
            self._preload_vega(job_cases)
        except STOP_ERRORS as exc:
            self.logger.info(f"Stopping early, the remaining cases sync on the next run: {exc}")
            return True
        except Exception as exc:
            # Syncing without the incidents and signals would read as "Vega removed them". Try these cases later.
            self.logger.error(
                f"Unable to read the Vega incidents of {len(job_cases)} case(s); they are tried again: {exc}"
            )
            for job_case in job_cases:
                case_id = str(job_case.case_detail.id_)
                if not self.run.retry_later(case_id):
                    self.run.done.add(case_id)
            return False
        for job_case in job_cases:
            case_id = str(job_case.case_detail.id_)
            if case_id in self.run.gone:
                continue
            if case_id in self.run.stale:
                # The case changed under this run (it took in another case): read it again next run.
                continue
            if self.run.out_of_time():
                return True
            try:
                sync_case(self.run, job_case)
            except STOP_ERRORS as exc:
                self.logger.info(f"Stopping early, the remaining cases sync on the next run: {exc}")
                if isinstance(exc, VegaUnavailableException):
                    # Vega is down, or one request of this case never gets through. The growing pause
                    # lets the next run start with other cases either way.
                    self.run.retry_later(case_id, limit=None)
                return True
            except Later as exc:
                self.logger.info(f"Case {case_id}: {exc}; it is checked again shortly.")
                self.run.retry_later(case_id, limit=None, max_minutes=_WAIT_RETRY_MINUTES)
                if isinstance(exc, ClosedFirst):
                    self.run.index["retry"][case_id]["cw"] = 1
                continue
            except Exception as exc:
                attempt = int((self.run.index["retry"].get(case_id) or {}).get("f") or 0) + 1
                tried_again = (
                    self.run.retry_later(case_id, limit=OWED_WRITE_ATTEMPTS)
                    if isinstance(exc, OwedWrites)
                    else self.run.retry_later(case_id)
                )
                if tried_again:
                    self.logger.error(f"Sync of case {case_id} failed (attempt {attempt}); it is tried again: {exc}")
                    continue
                self.logger.error(
                    f"Sync of case {case_id} failed {attempt} times; it is tried again "
                    f"{'in a few hours, or sooner' if self.run.is_parked(case_id) else 'only'} when it or its "
                    f"incident changes: {exc}"
                )
            else:
                self.run.index["retry"].pop(case_id, None)
            self.run.done.add(case_id)
            if case_id in self.run.index["cases"]:
                self.run.index["cases"][case_id]["w"] = int(
                    getattr(job_case.case_detail, "modification_time_unix_time_ms", 0) or 0
                )
        return False

    def _set_watermark(self, modified: list[tuple[str, int, bool]], handled: set[str]) -> None:
        """Move the SecOps watermark up to, but never past, the first modified case this run did not finish.

        BaseSyncJob saves the time of the last entry of ``sorted_modified_ids``
        and the next run lists the cases modified after it.
        """
        reached: list[tuple[str, int]] = []
        for case_id, modified_ms, _tagged in modified:
            if case_id in handled:
                reached = [(case_id, int(modified_ms))]
                continue
            just_before = int(modified_ms) - 1
            reached = [(case_id, just_before)] if just_before > int(self.last_run_time) else []
            break
        self.sorted_modified_ids = reached

    def _prepare_cases(self, case_ids: list[str], modified_times: dict[str, int]) -> list[JobCase]:
        prepared: list[JobCase] = []
        tracked = self.run.index["cases"]
        for case_id in case_ids:
            if self.run.out_of_time():
                break
            if case_id in self.run.gone:
                continue
            try:
                detail = self.run.read_case(case_id)
            except Exception as exc:
                outcome = self.run.read_failed(case_id, exc)
                if outcome == GONE:
                    self.run.forget_case(case_id, f"SecOps no longer has it ({exc})", gone=GONE)
                elif outcome == UNKNOWN:
                    self.logger.warn(f"Unable to read case {case_id}; it is tried again: {exc}")
                else:
                    self.logger.error(
                        f"Case {case_id} could not be read on {READ_FAILURES} runs; it is read again when it or its "
                        f"Vega incident changes: {exc}"
                    )
                    self.run.done.add(case_id)
                continue
            if getattr(detail, "status", None) == CaseDataStatus.MERGED:
                self.run.forget_case(case_id, "SecOps reports it as merged into another case", gone=MERGED)
                continue
            self.run.read_ok(case_id)
            environment = str(getattr(detail, "environment", None) or "")
            if case_id not in tracked and environment and environment != str(self.params.environment_name):
                # Found by its ticket id, not by the listing of this job's environment.
                self.run.index["probed"].append(case_id)
                self.run.index["retry"].pop(case_id, None)
                self.run.done.add(case_id)
                continue
            job_case = JobCase(case_detail=detail, modification_time=modified_times.get(case_id, 0))
            if not incident_ids_of_case(job_case):
                if case_id in tracked:
                    self.run.forget_case(case_id, "it no longer holds a Vega alert")
                else:
                    self.run.index["probed"].append(case_id)
                    self.run.index["retry"].pop(case_id, None)
                    self.run.done.add(case_id)
                continue
            if case_id not in tracked and has_vega_tag(job_case):
                created = int(getattr(detail, "creation_time_unix_time_ms", 0) or 0)
                seen_before = case_id in self.run.index["retry"] or case_id in self.run.index["pending"]
                if created > int(self.run.index.get("started") or 0) and case_id.isdigit() and not seen_before:
                    # A case made after this job started arrived with the tag: the rule works. Case ids count
                    # upwards, so every case below this one may predate the rule and is still looked into.
                    self.run.index["tag_rule_works"] = True
                    self.run.index["older_to"] = min(
                        int(self.run.index.get("older_to") or int(case_id)), int(case_id) - 1
                    )
            elif (
                case_id not in tracked
                and not self.run.untagged_logged
                and not (case_id.isdigit() and int(case_id) <= int(self.run.index.get("older_to") or 0))
            ):
                self.run.untagged_logged = True
                self.logger.warn(
                    f"Case {case_id} holds Vega alerts but has no '{constants.SYNC_ALERTS_TAG}' tag. The job found it "
                    "anyway and tags it now, but that takes longer than it should: add the tag rule from the guide "
                    f"(tag '{constants.SYNC_ALERTS_TAG}' for product Vega)."
                )
            prepared.append(job_case)
        return prepared

    def _preload_vega(self, job_cases: list[JobCase]) -> None:
        """Read every incident of these cases in as few Vega requests as possible."""
        incident_ids: list[str] = []
        for job_case in job_cases:
            state = self.run.state(job_case.case_detail.id_)
            for incident_id in [state.incident_id, *incident_ids_of_case(job_case)]:
                if incident_id and incident_id not in incident_ids and incident_id not in self.run.incidents:
                    incident_ids.append(incident_id)
        if incident_ids:
            # An incident Vega answers with an error is asked for again when its case is synced, and fails
            # that case alone.
            unanswered: list[str] = []
            found = self.manager.get_incidents_by_ids(incident_ids, unanswered=unanswered)
            for incident_id in incident_ids:
                if incident_id not in unanswered:
                    # An id Vega does not return is remembered as empty: the incident does not exist for this key.
                    self.run.incidents[incident_id] = found.get(incident_id) or {}
            for record in found.values():
                self.run.incidents[str(record.get("id"))] = record


def main() -> None:
    SyncAlerts().start()


if __name__ == "__main__":
    main()
