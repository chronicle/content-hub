"""Which cases a run looks at: changes in Vega, cases an earlier version opened, new comments."""

from __future__ import annotations

import math
import operator
from datetime import timedelta
from typing import TYPE_CHECKING

from TIPCommon.rest.soar_api import (
    get_cases_by_timestamp_filter,
)

from . import constants
from .case_content import (
    is_integration_tag,
    orphaned_incident_note,
    tag_mark,
)
from .exceptions import (
    VegaDeadlineException,
    VegaException,
    VegaFeedException,
    VegaRateLimitException,
    VegaUnauthorizedException,
)
from .feed import FeedPosition, read_changes
from .job_run import PROBE_LIMIT, STOP_ERRORS, SyncRun, comments_marker, ms_to_iso
from .mapping import (
    user_status,
)
from .utils import parse_iso_timestamp, to_iso

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


_FEED_PAGE = 100
_FEED_MAX_PAGES = 5
# How long the case an incident's case was merged into has to show up before the incident is told it has none.
_ORPHAN_NOTE_MINUTES = 30
_LOOKED_MEMORY = 5000
_LOOKUP_MAX_CASES = 5
# Runs in a row on which the case lookup may fail before an incident is passed over.
_LOOKUP_RETRY_RUNS = 5
# Runs in a row without an answer after which the one-time pass over the open incidents ends (half a day of runs).
_PASS_GIVE_UP_RUNS = 720
_MS_PER_DAY = 86_400_000


def _second_after(iso: str) -> str:
    """The next whole second: a request up to there returns every incident created in the second of ``iso``."""
    moment = parse_iso_timestamp(iso)
    return to_iso(moment + timedelta(seconds=1)) if moment is not None else ""


def discover_vega_changes(run: SyncRun) -> None:
    """Queue the cases whose Vega incident changed since the last run.

    The position is saved as soon as a change is queued, so a run that
    ends early loses none: the queue is worked off on the next runs.
    """
    start = FeedPosition.from_json(run.index.get("feed")) or FeedPosition(ms_to_iso(run.last_run_time), 0)
    saved = parse_iso_timestamp(start.updated_from)
    if saved is not None and not start.offset:
        start = FeedPosition(to_iso(saved - timedelta(seconds=constants.JOB_FEED_OVERLAP_SECONDS)), 0)
    newest = FeedPosition.from_json(run.index.get("feed")) or start

    def fetch(updated_from: str, offset: int, limit: int) -> list[SingleJson]:
        return run.vega.get_incident_changes(updated_from, limit=limit, offset=offset)

    try:
        for read, (incident, after) in enumerate(read_changes(fetch, start, _FEED_PAGE), start=1):
            incident_id = str(incident.get("id") or "")
            if not run.cases_of_incident.get(incident_id) and not find_earlier_case(run, incident):
                # No lookup left in this run: the position stays before this incident, so the next run asks.
                break
            for case_id in run.cases_of_incident.get(incident_id, []):
                seen = str((run.index["cases"].get(case_id) or {}).get("u") or "")
                if seen != str(incident.get("lastUpdated") or ""):
                    run.queue(case_id)
            reached = parse_iso_timestamp(after.updated_from) or saved
            furthest = parse_iso_timestamp(newest.updated_from) or saved
            if after.offset or furthest is None or (reached is not None and reached >= furthest):
                newest = after
                run.index["feed"] = after.to_json()
            if read >= _FEED_PAGE * _FEED_MAX_PAGES or run.out_of_time():
                break
    except VegaFeedException as exc:
        # What changed in SecOps still has to reach Vega on this run.
        run.log.error(f"Later Vega changes are not read on this run; the next run asks again: {exc}")


def adopt_earlier_cases(run: SyncRun) -> None:
    """On this version's first runs, find the case of every incident that was open when its job started.

    A case an earlier version opened is unknown to this job. Once it is
    recorded as it is, a later change on either side is a change, and
    travels. Without this pass the job would meet such a case only when
    it changes, and could not tell what changed. The pass goes through
    the open incidents once, newest first because those are the cases
    analysts work on, a few lookups per run, and then ends.

    Its place is a creation time: everything created later is handled.
    An offset alone would not do: incidents are resolved while the pass
    runs, the list gets shorter, and the incidents behind an offset move
    up past it. The pass never passes an incident over: when SecOps
    does not answer a lookup it stops there and asks again next run.
    """
    if "adopt" not in run.index:
        return
    if int(run.index.get("lookup_fails") or 0) >= _PASS_GIVE_UP_RUNS:
        del run.index["adopt"]
        run.log.warn(
            f"SecOps did not answer the case lookup on {_PASS_GIVE_UP_RUNS} runs in a row. The cases of incidents "
            "that were open when this job started are taken over only when they change."
        )
        return
    created_to = str(run.index["adopt"] or "") or _second_after(ms_to_iso(int(run.index.get("started") or 0)))
    offset = 0
    while not run.out_of_time():
        try:
            page = run.vega.get_open_incidents_created_until(created_to, limit=_FEED_PAGE, offset=offset)
        except (VegaDeadlineException, VegaRateLimitException, VegaUnauthorizedException):
            raise
        except VegaException as exc:
            run.log.warn(f"Unable to list the incidents that were open when this job started: {exc}")
            return
        reached = created_to
        for incident in page:
            incident_id = str(incident.get("id") or "")
            if not run.cases_of_incident.get(incident_id) and not find_earlier_case(run, incident, wait=True):
                return
            # ISO times in one format compare as text. The place only ever moves back in time.
            reached = min(reached, _second_after(str(incident.get("createdAt") or "")) or reached)
            run.index["adopt"] = reached
        if len(page) < _FEED_PAGE:
            del run.index["adopt"]
            run.log.info("Every incident that was open when this job started has been looked up.")
            return
        if reached == created_to:
            # A whole page of incidents created in one second: the same request, further in.
            offset += len(page)
        else:
            created_to, offset = reached, 0


def find_earlier_case(run: SyncRun, incident: SingleJson, wait: bool = False) -> bool:
    """Ask SecOps for the case of an incident that is older than this job.

    A case that an earlier version opened is unknown to this job until
    it changes in SecOps. It is found by the ticket id of the incident's
    alert, once per incident, and queued like any changed case.

    Returns False when the incident needs a lookup and this run cannot
    make it: the reader stays before the incident and the next run asks
    again. Lookups get a third of the run's time, so the cases they find
    are synced in the rest. A lookup that fails is asked again too. Only
    the reader of Vega changes (``wait`` False) passes an incident over,
    after ``_LOOKUP_RETRY_RUNS`` runs in a row without an answer, or one
    incident SecOps cannot answer would hold up every change behind it.
    """
    incident_id = str(incident.get("id") or "")
    created = parse_iso_timestamp(str(incident.get("createdAt") or ""))
    started = int(run.index.get("started") or 0)
    looked = run.index.setdefault("looked", [])
    if not incident_id or created is None or created.timestamp() * 1000 >= started or incident_id in looked:
        return True
    if run.lookups >= PROBE_LIMIT or run.lookup_time_used():
        return False
    failing_runs = int(run.index.get("lookup_fails") or 0)
    if run.lookup_failed:
        # One failed lookup is enough for a run.
        return not wait and failing_runs >= _LOOKUP_RETRY_RUNS
    run.lookups += 1
    try:
        # SecOps matches the text anywhere in a ticket id, so the incident's id alone finds the alert of
        # version 1.0 ("Vega:<id>") and the alerts of every later version ("Vega:incident:<id>...").
        found = run.soar.get_cases_by_ticket_id(incident_id) or []
    except Exception as exc:
        run.lookup_failed = True
        run.index["lookup_fails"] = failing_runs = failing_runs + 1
        passed_over = not wait and failing_runs >= _LOOKUP_RETRY_RUNS
        run.log.warn(
            f"Unable to look up the case of Vega incident {incident_id} "
            f"({failing_runs} run(s) in a row without an answer); "
            + ("its case is found only when it changes in SecOps" if passed_over else "the next run asks again")
            + f": {exc}"
        )
        return passed_over
    run.index.pop("lookup_fails", None)
    looked.append(incident_id)
    del looked[:-_LOOKED_MEMORY]
    found = found if isinstance(found, list) else []
    if len(found) > _LOOKUP_MAX_CASES:
        # An incident of an earlier version has one case, with signals two or three. An answer this long
        # means the search matched something else.
        run.log.warn(f"The case lookup for Vega incident {incident_id} returned {len(found)} cases; none is taken.")
        return True
    tracked = run.index["cases"]
    for row in found:
        case_id = str(row.get("id") or row.get("caseId") or "") if isinstance(row, dict) else str(row)
        if case_id.isdigit() and case_id not in tracked and case_id not in run.index["probed"]:
            run.log.info(f"Vega incident {incident_id}: its earlier case {case_id} is looked at.")
            run.queue(case_id)
            # The queue keeps a case only while something says it is still to do.
            run.index["retry"].setdefault(case_id, {"f": 0})
    return True


def tell_orphans(run: SyncRun) -> None:
    """Tell an incident, once, that SecOps merged its case into a case this job does not see it in.

    That is a case of another product, or a case with more alerts than
    SecOps lists. The incident is open in Vega and nothing syncs it any
    more, so a note in Vega is the least it is owed.
    """
    now = int(run.now_ms)
    for incident_id, record in list(run.index["gone"].items()):
        if not (record.get("p") and record.get("s")) or record.get("n"):
            continue
        if now - int(record.get("t") or 0) < _ORPHAN_NOTE_MINUTES * 60_000 or run.out_of_time():
            continue
        if incident_id in run.case_of_incident or incident_id in run.guest_case:
            continue
        incident = run.incident(incident_id)
        record["n"] = 1
        if not incident or user_status(incident) in constants.CLOSED_USER_STATUSES:
            continue
        if not run.two_way(constants.COMMENTS_BIDIRECTIONAL_PARAM_ATTR):
            continue
        try:
            run.vega.update_incidents({
                "incidentIds": [incident_id],
                "comment": f"{constants.COMMENT_PREFIX_SECOPS} {orphaned_incident_note(record.get('c'))}",
            })
            run.log.info(
                f"Vega incident {incident_id}: its case {record.get('c')} was merged into a case this job "
                "does not follow it in; the incident was told."
            )
        except STOP_ERRORS:
            record.pop("n", None)
            raise
        except Exception as exc:
            run.log.warn(f"Unable to tell Vega incident {incident_id} that its case was merged away: {exc}")


def sweep_comments(run: SyncRun) -> None:
    """Re-read a slice of the open cases' incidents for new comments.

    Vega does not move an incident's lastUpdated when a comment is added,
    so the change feed never reports a comment on its own.
    """
    cases = run.index["cases"]
    open_cases = sorted(case_id for case_id, entry in cases.items() if entry.get("i") and not entry.get("c"))
    if not open_cases:
        return
    start = int(run.index.get("sweep") or 0) % len(open_cases)
    batch = open_cases[start : start + constants.COMMENT_SWEEP_BATCH]
    run.index["sweep"] = (start + len(batch)) % len(open_cases)
    # An incident Vega answers with an error is passed over: the others are still looked at.
    incidents = run.vega.get_incidents_by_ids([cases[case_id]["i"] for case_id in batch], unanswered=[])
    for case_id in batch:
        entry = cases[case_id]
        incident = incidents.get(entry["i"])
        if not incident:
            continue
        run.incidents[str(incident.get("id") or entry["i"])] = incident
        changed = str(incident.get("lastUpdated") or "") != str(entry.get("u") or "")
        if changed or comments_marker(incident) != str(entry.get("k") or ""):
            run.queue(case_id)


# Open cases whose tags one search reads, and searches a run makes at most: past 1,000 open cases, the cases
# take turns, and a tag change is seen within a few runs.
_TAG_SWEEP_BATCH = 200
_TAG_SWEEP_SEARCHES = 5


def sweep_tags(run: SyncRun) -> None:
    """Read the tags of the open cases this job keeps, and sync each case whose tags changed.

    SecOps does not move a case's update time when a tag is added or
    removed, so the search for modified cases never reports a tag on its own.
    """
    cases = run.index["cases"]
    open_cases = sorted(
        int(case_id) for case_id, entry in cases.items() if case_id.isdigit() and entry.get("i") and not entry.get("c")
    )
    if not open_cases:
        return
    if not run.labels_refused:
        owed = [case_id for case_id in open_cases if cases[str(case_id)].get("l")]
        for case_id in owed[: constants.OWED_LABELS_BATCH]:
            run.queue(str(case_id))
    window = _TAG_SWEEP_BATCH * _TAG_SWEEP_SEARCHES
    start = int(run.index.get("tag_sweep") or 0) % len(open_cases)
    turn = (open_cases[start:] + open_cases[:start])[:window]
    now = int(run.now_ms)
    for offset in range(0, len(turn), _TAG_SWEEP_BATCH):
        if run.out_of_time():
            break
        batch = turn[offset : offset + _TAG_SWEEP_BATCH]
        run.index["tag_sweep"] = (start + offset + len(batch)) % len(open_cases)
        rows = get_cases_by_timestamp_filter(
            chronicle_soar=run.soar,
            start_time=0,
            end_time=now,
            time_range_filter=max(1, math.ceil(now / _MS_PER_DAY)),
            environments=[run.params.environment_name],
            case_ids=batch,
        )
        for row in rows or []:
            entry = cases.get(str(row.get("id") or "")) if isinstance(row, dict) else None
            if entry is None:
                continue
            names = [str(tag.get("displayName") or "") for tag in row.get("tags") or [] if isinstance(tag, dict)]
            mark = tag_mark([name for name in names if not is_integration_tag(name)])
            if entry.get("g") and entry["g"] != mark:
                run.queue(str(row["id"]))
            entry["g"] = mark


def modified_cases(run: SyncRun) -> list[tuple[str, int, bool]]:
    """Every case of the environment modified since the watermark: id, modification time, has the Vega tag."""
    now = int(run.now_ms)
    days = max(1, math.ceil((now - int(run.last_run_time)) / _MS_PER_DAY))
    rows = get_cases_by_timestamp_filter(
        chronicle_soar=run.soar,
        start_time=run.last_run_time,
        end_time=now,
        time_range_filter=days,
        environments=[run.params.environment_name],
    )
    wanted = constants.SYNC_ALERTS_TAG.casefold()
    found: list[tuple[str, int, bool]] = []
    for row in rows or []:
        if not isinstance(row, dict) or not row.get("id"):
            continue
        try:
            modified = int(row.get("updateTime") or 0)
        except (TypeError, ValueError):
            continue
        tags = {str(tag.get("displayName") or "").casefold() for tag in row.get("tags") or [] if isinstance(tag, dict)}
        found.append((str(row["id"]), modified, wanted in tags))
    return sorted(found, key=operator.itemgetter(1))
