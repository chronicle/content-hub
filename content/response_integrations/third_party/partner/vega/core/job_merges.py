"""Merges: cases merged in SecOps, incidents merged in Vega, and what each side is told."""

from __future__ import annotations

from typing import TYPE_CHECKING

from TIPCommon.base.job.job_case import JobCase

from . import constants
from .case_content import (
    incident_display_id,
    merged_case_note,
    see_in_vega,
    separate_incidents_note,
)
from .comment_sync import (
    comment_fingerprint,
)
from .job_run import (
    EMPTY,
    EVIDENCE_MS,
    GONE,
    MERGED,
    STOP_ERRORS,
    UNKNOWN,
    Later,
    SyncRun,
    alert_count,
    alerts_of,
    refused,
)
from .mapping import (
    related_incidents,
    user_status,
)
from .secops_cases import (
    cases_merge_url,
    merge_cases,
    merged_sources,
)
from .sync_state import CaseSyncState

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


# Attempts at a case merge before the two cases are kept apart: when SecOps refuses and the two hold more
# alerts than one case holds, and when the merge fails for any other reason.
_MERGE_REFUSALS = 3
_MERGE_FAILURES = 5
_MERGE_RETRY_MS = 3_600_000


def merge_recorded(run: SyncRun, case_id: str, other: str) -> bool:
    """True when SecOps itself recorded that case ``other`` was merged into case ``case_id``."""
    if case_id not in run.merge_records:
        run.merge_records[case_id] = merged_sources(run.soar, case_id)
    if run.merge_records[case_id] is None:
        raise Later(f"the wall of case {case_id} could not be read to see whether case {other} was merged into it")
    return str(other) in run.merge_records[case_id]


def absorbed_cases(
    run: SyncRun, job_case: JobCase, ticket_incidents: list[str], state: CaseSyncState, history: bool
) -> dict[str, CaseSyncState]:
    """Find the cases an analyst merged into this one and take over what the job knew about them.

    A case continues another one when that case is gone from SecOps and
    this case holds at least as many alerts of its incidents as it held.
    One alert of another incident proves nothing: an analyst may have
    moved a single alert, or the alert grouping rule may be wrong.

    Merging incidents in Vega cannot be undone, so an absorbed incident
    becomes a candidate for it only when SecOps itself reported its case
    as merged. A case that SecOps merely stopped returning is continued
    here, and its incident is kept separate in Vega.

    Returns the saved state of each absorbed case, by its incident.
    """
    case_id = str(job_case.case_detail.id_)
    cases, gone = run.index["cases"], run.index["gone"]
    now = int(run.now_ms)
    absorbed: dict[str, CaseSyncState] = {}
    others = [incident_id for incident_id in ticket_incidents if incident_id != state.incident_id]
    # First learn what became of every case in question, then act: a wait in the middle must not leave
    # half of the merged cases taken over.
    for incident_id in others:
        for other in list(run.cases_of_incident.get(incident_id, [])):
            entry = cases.get(other) or {}
            if other == case_id or entry.get("c") or now - int(entry.get("x") or 0) < EVIDENCE_MS:
                continue
            fate = run.fate_of(other)
            if fate == MERGED:
                run.forget_case(other, "SecOps reports it as merged into another case", gone=MERGED)
            elif fate == GONE:
                run.forget_case(other, "SecOps no longer has it", gone=GONE)
            elif fate == EMPTY:
                run.forget_case(other, "it no longer holds a Vega alert")
            elif fate == UNKNOWN:
                # Until it is known whether that case was merged into this one, anything written here
                # could repeat what it already holds: its insight, its comments.
                raise Later(f"SecOps does not return case {other}, which held one of its Vega incidents")
    # Where SecOps lists only the first 50 alerts of a case and keeps no record of merges (a SOAR-only
    # platform), a case merged into a bigger case is not recognised here; its incident is told by
    # job_discovery.tell_orphans.
    for incident_id in others:
        record = gone.get(incident_id) or {}
        other = str(record.get("c") or "")
        if not other or other == case_id or now - int(record.get("t") or 0) > EVIDENCE_MS:
            continue
        earlier = run.state(other)
        family = {incident_id, *earlier.merged_incidents, *earlier.absorbed, *earlier.separate}
        # SecOps's own record of the merge is proof by itself. Without it, the alerts must all be here.
        recorded = merge_recorded(run, case_id, other)
        if not recorded and alerts_of(job_case, family) < max(earlier.alert_count, 1):
            continue
        del gone[incident_id]
        absorbed[incident_id] = earlier
        state.to_case.extend(earlier.to_case)
        state.to_vega.extend(earlier.to_vega)
        # The entities and the alerts they sit on came along with the merge.
        state.entities.extend(item for item in earlier.entities if item not in state.entities)
        state.left_out.extend(item for item in earlier.left_out if item not in state.left_out)
        state.take_tags_of(earlier)
        for merged in earlier.merged_incidents:
            if merged not in state.merged_incidents:
                state.merged_incidents.append(merged)
        # Incidents that were kept separate there are told again: their case is this one now.
        keep_separate(state, [item for item in earlier.separate if item not in state.merged_incidents])
        if incident_id in state.absorbed or incident_id in state.merged_incidents or incident_id in state.separate:
            continue
        if history and not record.get("s"):
            # Merged before this version's job looked at either case: recorded, and left as it is.
            state.merged_incidents.append(incident_id)
        elif recorded or (record.get("p") and earlier.alert_count):
            state.absorbed.append(incident_id)
        else:
            why = (
                f"SecOps has no record that case {other} was merged into this case"
                if not record.get("p")
                else f"the job never counted the alerts of case {other}"
            )
            run.log.info(
                f"Case {case_id} continues case {other}. {why[0].upper()}{why[1:]}: that is no proof of a case "
                f"merge, so Vega incident {incident_id} is not merged in Vega."
            )
            keep_separate(state, [incident_id])
    return absorbed


def keep_separate(state: CaseSyncState, incident_ids: list[str]) -> None:
    """Record incidents that stay separate in Vega although their case is part of this one, and that the
    case and each of them still have to be told."""
    for incident_id in incident_ids:
        if incident_id not in state.separate:
            state.separate.append(incident_id)
        if incident_id not in state.notices:
            state.notices.append(incident_id)
        if incident_id not in state.vega_notices:
            state.vega_notices.append(incident_id)
    state.absorbed = [item for item in state.absorbed if item not in incident_ids]


def join_duplicate_case(
    run: SyncRun, job_case: JobCase, state: CaseSyncState, primary_id: str, ticket_incidents: list[str]
) -> bool | str:
    """One open case per incident: merge this case into the one that already holds the incident.

    This is how a merge in Vega reaches SecOps: both cases then follow
    the same incident. Returns True when this case no longer exists
    afterwards, False when there is nothing to merge, and the other
    case's id when the merge is still to happen.
    """
    case_id = str(job_case.case_detail.id_)
    other = run.case_of_incident.get(primary_id)
    if not other or other == case_id or job_case.case_detail.is_closed:
        return False
    limit = run.case_alert_limit(job_case.case_detail)
    if other in state.apart:
        # Kept apart because SecOps did not merge the two. Once they fit into one case the merge is tried
        # again; after a failure that was not about the alert limit, an hour later at the earliest.
        asked = int((run.index["cases"].get(case_id) or {}).get("rt") or 0)
        if not limit or alert_count(job_case.case_detail) + run.alerts_in(other) > limit:
            return False
        if int(run.now_ms) - asked < _MERGE_RETRY_MS:
            return False
        state.apart.remove(other)
    merge_url = cases_merge_url(run.soar)
    if not merge_url:
        if not run.merge_unavailable_logged:
            run.log.warn(
                "This SecOps instance does not expose the case merge API; "
                f"cases {other} and {case_id} both hold Vega incident {primary_id}. Merge them by hand."
            )
            run.merge_unavailable_logged = True
        return False
    try:
        survivor = str(merge_cases(run.soar, merge_url, int(other), int(case_id)))
    except Exception as exc:
        together = alert_count(job_case.case_detail) + run.alerts_in(other)
        entry = run.index["cases"].setdefault(case_id, {})
        entry["r"] = int(entry.get("r") or 0) + 1
        said_no = refused(exc) or isinstance(exc, RuntimeError)
        over_limit = bool(limit) and together > limit and said_no
        if not over_limit:
            entry["rt"] = int(run.now_ms)
        # SecOps does not merge two cases that together hold more alerts than one case holds, and asking
        # on does not change that. Another answer may pass, so it gets more attempts. Either way the
        # asking ends: the two cases stay, both say so, and the case that was waiting for this one
        # is synced again.
        if entry["r"] >= (_MERGE_REFUSALS if over_limit else _MERGE_FAILURES):
            detail = f"together they hold {together} alerts, and one case holds at most {limit}" if over_limit else ""
            if keep_apart(run, job_case, state, other, primary_id, detail):
                entry.pop("r", None)
                return False
        run.log.warn(
            f"{'SecOps refused to merge' if said_no else 'Unable to merge'} case {case_id} into case {other}; "
            f"it is tried again: {exc}"
        )
        return other
    run.log.info(
        f"Merged case {case_id} into case {other}: both hold Vega incident {primary_id}."
        + ("" if survivor == other else f" SecOps continues them as case {survivor}.")
    )
    kept = run.state(other)
    if kept.is_new:
        # Not synced by this version yet: its first sync still decides whether it is left as it is.
        kept.unseen = True
    kept.to_case.extend(state.to_case)
    kept.to_vega.extend(state.to_vega)
    kept.apart = [item for item in kept.apart if item not in (case_id, other)]
    kept.entities.extend(item for item in state.entities if item not in kept.entities)
    kept.left_out.extend(item for item in state.left_out if item not in kept.left_out)
    kept.take_tags_of(state)
    # The incidents this case stood for are one with the incident in Vega already: never merge them again.
    for incident_id in [state.incident_id, *ticket_incidents, *state.merged_incidents]:
        if incident_id and incident_id != primary_id and incident_id not in kept.merged_incidents:
            kept.merged_incidents.append(incident_id)
    cases = run.index["cases"]
    entry = cases.get(other) or {}
    for retired in {case_id, other} - {survivor}:
        run.forget_case(retired, f"it continues as case {survivor}")
    entry = {**entry, "i": primary_id, "u": "", "c": 0}
    entry.pop("w", None)
    cases[survivor] = entry
    run.save_state(survivor, kept)
    run.gone.discard(survivor)
    run.gone.add(case_id)
    run.case_of_incident[primary_id] = survivor
    holders = run.cases_of_incident.setdefault(primary_id, [])
    if survivor not in holders:
        holders.append(survivor)
    run.stale.add(survivor)
    run.queue(survivor)
    return True


def keep_apart(
    run: SyncRun, job_case: JobCase, state: CaseSyncState, other: str, incident_id: str, detail: str
) -> bool:
    """Two cases of one incident that SecOps does not merge stay two cases, and each names the other.

    ``detail`` says why, when the reason is known: the alert limit. False while one of the two could not
    be told: the next sync tells the one that is missing.
    """
    case_id = str(job_case.case_detail.id_)
    incident = run.incident(incident_id)
    name = incident_display_id(incident) or "one Vega incident"
    kept = run.state(other)
    told = True
    for here, there, memory in ((case_id, other, state), (other, case_id, kept)):
        text = (
            f"{constants.COMMENT_PREFIX_VEGA} This case and case {there} both hold signals of {name}. "
            + (
                f"SecOps did not merge them: {detail}. They stay two cases."
                if detail
                else "SecOps did not merge them when the integration asked. They stay two cases; merge them by "
                "hand if you want one."
            )
            + see_in_vega("the incident", incident)
        )
        mark = comment_fingerprint(text)
        if mark in memory.to_vega:
            continue
        try:
            run.soar.add_comment(case_id=int(here), comment=text, alert_identifier=None)
        except Exception as exc:
            run.log.warn(f"Unable to tell case {here} that it stays apart from case {there}: {exc}")
            told = False
            continue
        # The job's own note is not a comment to copy to Vega.
        memory.to_vega.append(mark)
    if told:
        for there, memory in ((other, state), (case_id, kept)):
            if there not in memory.apart:
                memory.apart.append(there)
        run.log.warn(
            f"Cases {other} and {case_id} both hold Vega incident {incident_id} and stay two cases: "
            + (f"{detail}." if detail else "SecOps did not merge them.")
        )
    run.save_state(other, kept)
    return told


def merges_to_vega(run: SyncRun) -> bool:
    """The Merge Vega Incidents switch. Off when the job instance does not have the parameter yet."""
    return bool(getattr(run.params, constants.MERGE_VEGA_INCIDENTS_PARAM_ATTR, None) or False)


def merge_incidents_in_vega(
    run: SyncRun,
    job_case: JobCase,
    primary: SingleJson,
    ticket_incidents: list[str],
    state: CaseSyncState,
) -> None:
    """An analyst merged two cases in SecOps: merge their incidents in Vega the same way, or say why not.

    A merge in Vega cannot be undone. The job makes one only when the
    Merge Vega Incidents setting is on, SecOps itself reported the other
    case as merged and its alerts are in this case (see
    ``absorbed_cases``). Cases merged before this version took over
    are never candidates. In every other case the incidents stay
    separate in Vega and the job says so on the case and on the incident.
    """
    case_id = int(job_case.case_detail.id_)
    primary_id = str(primary["id"])
    others: list[str] = []
    for incident_id in ticket_incidents:
        incident = run.incident(incident_id)
        if not incident or user_status(incident) in constants.CLOSED_USER_STATUSES:
            continue
        if incident_id != primary_id and incident_id not in others:
            others.append(incident_id)
    settled = state.merged_incidents + state.separate
    sources = [item for item in others if item in state.absorbed and item not in settled]
    unexplained = [item for item in others if item not in state.absorbed and item not in settled]
    if unexplained and state.alert_count != alert_count(job_case.case_detail):
        run.log.info(
            f"Case {case_id} holds alerts of {len(others) + 1} open Vega incidents. They are merged in Vega only "
            "when their cases were merged in SecOps; if alerts of different incidents share cases regularly, "
            "check the alert grouping rule."
        )
    # An absorbed incident that Vega has resolved or merged since then needs nothing more.
    for incident_id in list(state.absorbed):
        if user_status(run.incident(incident_id) or {}) in constants.CLOSED_USER_STATUSES:
            state.absorbed.remove(incident_id)
            if incident_id not in state.merged_incidents:
                state.merged_incidents.append(incident_id)
    if not sources:
        return
    if not merges_to_vega(
        run,
    ):
        why = "the job's Merge Vega Incidents setting is off"
    elif user_status(primary) in constants.CLOSED_USER_STATUSES:
        why = f"incident {primary_id} is already resolved in Vega"
    else:
        try:
            run.vega.merge_incidents(sources, primary_id, reason=f"Cases merged in Google SecOps (case {case_id}).")
        except STOP_ERRORS:
            # Vega was not reached, or not in time: nothing is recorded and the merge is tried again.
            raise
        except Exception as exc:
            if merged_in_vega(run, sources, primary_id):
                # An earlier attempt whose answer was lost did the merge; Vega refuses to do it twice.
                state.merged_incidents.extend(sources)
                state.absorbed = [item for item in state.absorbed if item not in sources]
                run.log.info(f"Case {case_id}: Vega incident(s) {', '.join(sources)} are merged into {primary_id}.")
                return
            # Vega refuses a merge it cannot do (another scope, a closed incident) the same way every time.
            why = f"Vega refused the merge: {exc}"
        else:
            state.merged_incidents.extend(sources)
            state.absorbed = [item for item in state.absorbed if item not in sources]
            run.log.info(f"Case {case_id}: merged Vega incident(s) {', '.join(sources)} into {primary_id}.")
            return
    run.log.warn(
        f"Case {case_id}: Vega incident(s) {', '.join(sources)} stay separate from {primary_id} in Vega, "
        f"because {why}. Merge them in Vega by hand to keep one incident per case."
    )
    keep_separate(state, sources)


def merged_in_vega(run: SyncRun, incident_ids: list[str], target_id: str) -> bool:
    """Read the incidents again: True when Vega shows every one of them as merged into the target."""
    try:
        fresh = run.vega.get_incidents_by_ids(incident_ids)
    except STOP_ERRORS:
        raise
    except Exception:
        return False
    for incident_id in incident_ids:
        run.incidents[incident_id] = fresh.get(incident_id) or {}
    return all(
        user_status(run.incidents[incident_id]) == constants.MERGED_USER_STATUS
        and target_id in related_incidents(run.incidents[incident_id], constants.RELATION_MERGED_INTO)
        for incident_id in incident_ids
    )


def post_merge_notices(run: SyncRun, job_case: JobCase, state: CaseSyncState, primary: SingleJson) -> None:
    """Tell both sides, once each, about incidents that stay separate in Vega after a case merge in SecOps.

    The case is always told. The incident in Vega is told only while Sync Comments Both Ways is on: with
    every two-way switch off the job writes nothing to Vega.
    """
    case_id = int(job_case.case_detail.id_)

    def still_open(incident_ids: list[str]) -> list[SingleJson]:
        incidents = [run.incident(incident_id) for incident_id in incident_ids]
        return [item for item in incidents if item and user_status(item) not in constants.CLOSED_USER_STATUSES]

    if state.notices and not job_case.case_detail.is_closed:
        incidents = still_open(state.notices)
        try:
            if incidents:
                run.soar.add_comment(
                    case_id=case_id,
                    comment=f"{constants.COMMENT_PREFIX_VEGA} {separate_incidents_note(incidents, primary)}",
                    alert_identifier=None,
                )
            state.notices = []
            # Saved at once: the note is never posted twice, whatever fails afterwards.
            run.save_state(case_id, state)
        except Exception as exc:
            run.log.warn(f"Unable to tell case {case_id} which incidents stay separate in Vega: {exc}")
            run.failed_writes.append("merge notice")
    for incident_id in list(state.vega_notices):
        incident = run.incident(incident_id)
        told_in_secops_only = not run.two_way(constants.COMMENTS_BIDIRECTIONAL_PARAM_ATTR)
        if told_in_secops_only or not incident or user_status(incident) == constants.MERGED_USER_STATUS:
            state.vega_notices.remove(incident_id)
            continue
        try:
            run.vega.update_incidents({
                "incidentIds": [str(incident["id"])],
                "comment": f"{constants.COMMENT_PREFIX_SECOPS} {merged_case_note(case_id, primary)}",
            })
        except STOP_ERRORS:
            raise
        except Exception as exc:
            run.log.warn(f"Unable to tell Vega incident {incident.get('id')} where its case went: {exc}")
            run.failed_writes.append("merge notice for Vega")
            continue
        state.vega_notices.remove(incident_id)
        run.save_state(case_id, state)
