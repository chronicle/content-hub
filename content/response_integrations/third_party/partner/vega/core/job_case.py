"""Sync one case with its Vega incident."""

from __future__ import annotations

from typing import TYPE_CHECKING

from . import constants
from .case_content import (
    incident_ids_from_soar_alert,
    parse_alert_additional_properties,
    published_v1_alert_kind,
    stale_verdict_tags,
    tag_mark,
)
from .exceptions import ClosedFirst, Later, OwedWrites
from .job_content import sync_custom_fields, sync_description, sync_entities, sync_insight, sync_tags, sync_title
from .job_merges import absorbed_cases, join_duplicate_case, merge_incidents_in_vega, post_merge_notices
from .job_priority import sync_priority
from .job_run import (
    SyncRun,
    alert_count,
    case_tag_names,
    comments_marker,
    incident_ids_of_case,
    is_incident_alert,
)
from .job_signals import tell_left_out_signals
from .job_two_way import sync_assignee, sync_comments, sync_status
from .mapping import (
    related_incidents,
    user_status,
)

if TYPE_CHECKING:
    from TIPCommon.base.job.job_case import JobCase
    from TIPCommon.data_models import AlertCard, CaseDetails
    from TIPCommon.types import SingleJson

    from .sync_state import CaseSyncState


_MERGE_TARGET_WAIT_MINUTES = 60


def _is_own_alert(alert: AlertCard) -> bool:
    """True for an alert this version's connector sent: only it writes the case priority among the alert's fields."""
    return "vega_case_priority" in parse_alert_additional_properties(getattr(alert, "additional_properties", None))


def is_adopted(run: SyncRun, job_case: JobCase, *, continues_tracked_cases: bool = False) -> bool:
    """True on the first touch of a case that an earlier version of the integration maintained.

    Such a case was created before this version first ran, or it holds
    an alert in the form version 1.0 used, or, when the job was deleted
    and created again during the upgrade and so starts with an empty
    memory, it already carries a verdict tag that only a Sync Cases job
    writes. A new case that continues cases this job tracked carries
    their alerts and tags too, and is not one of those.
    """
    alerts = job_case.case_detail.alerts or []
    # Version 1.0 had no job, so nothing tells when it was replaced. Its alerts do.
    if any(published_v1_alert_kind(alert) for alert in alerts):
        return True
    if any(is_incident_alert(alert) or _is_own_alert(alert) for alert in alerts):
        # Only this version sends alerts that carry the case priority, or an alert with this ticket: the
        # case is its own, whenever it was created.
        return False
    adopt_before = int(run.index.get("adopt_before") or 0)
    created = int(getattr(job_case.case_detail, "creation_time_unix_time_ms", 0) or 0)
    if adopt_before and created < adopt_before:
        return True
    return not continues_tracked_cases and bool(stale_verdict_tags(case_tag_names(job_case)))


def sync_case(run: SyncRun, job_case: JobCase) -> None:
    case_id = int(job_case.case_detail.id_)
    state = run.state(case_id)
    run.failed_writes = []
    run.waiting_for = ""
    try:
        sync_case_content(run, job_case, state)
    finally:
        # Saved whatever happens: each step records what it wrote, and a
        # step that is repeated after a failure must find that record.
        if str(case_id) not in run.gone:
            # Read from the run: after a merge that SecOps continues under this case's id, the state is the merged one.
            run.save_state(case_id, run.state(case_id))
    if run.failed_writes:
        raise OwedWrites("not written: " + ", ".join(run.failed_writes))
    if run.waiting_for:
        raise Later(run.waiting_for)


def sync_case_content(run: SyncRun, job_case: JobCase, state: CaseSyncState) -> None:
    detail = job_case.case_detail
    case_id = int(detail.id_)
    ticket_incidents = incident_ids_of_case(job_case)
    first_touch = state.is_new or state.unseen
    if (
        detail.is_closed
        and first_touch
        and (not state.waited or run.backlog or run.fresh_closed.intersection(ticket_incidents))
    ):
        # Closed before the job ever saw it: by an analyst or a playbook, or SecOps made it for one alert that
        # was closed on its own. Which of the two shows once every other case in the queue has been synced.
        if not state.waited:
            run.fresh_closed.update(ticket_incidents)
        state.waited, state.unseen = True, True
        raise ClosedFirst("it was closed before its first sync; the other cases in the queue are synced first")
    # A case that existed before this version's job started and comes to it with another case's alerts
    # already in it was merged before the job looked: that is history.
    created = int(getattr(detail, "creation_time_unix_time_ms", 0) or 0)
    history = first_touch and created < int(run.index.get("started") or 0)
    # Stays a first touch when the next step has to wait for another case.
    state.unseen = first_touch
    absorbed = absorbed_cases(run, job_case, ticket_incidents, state, history)
    if absorbed:
        # SecOps moves the wall of a merged case onto this one. What the job had already looked at there
        # is not looked at again here.
        looked = [int(earlier.priority.get("seen") or 0) for earlier in absorbed.values()]
        state.priority["seen"] = max([int(state.priority.get("seen") or 0), *looked])
    adopted = state.adopting or (first_touch and is_adopted(run, job_case, continues_tracked_cases=bool(absorbed)))
    state.adopting, state.unseen = adopted, False
    own_id = state.incident_id or first_incident(run, detail, ticket_incidents, absorbed)
    own = run.incident(own_id)
    if not own:
        run.log.warn(f"Case {case_id}: Vega does not return its incident ({own_id or 'none on its alerts'}).")
        return
    # An open case follows its incident into the incident it was merged into. A closed case stays with the
    # incident it was closed for: what becomes of the merged incident afterwards is not this case's story.
    primary = own if detail.is_closed else run.live(own)
    if primary is None:
        now = int(run.now_ms)
        state.merge_wait_since = state.merge_wait_since or now
        if now - state.merge_wait_since < _MERGE_TARGET_WAIT_MINUTES * 60_000:
            raise Later("its Vega incident was merged and Vega does not show the merged incident yet")
        run.log.warn(
            f"Case {case_id}: the incident its Vega incident was merged into did not appear within "
            f"{_MERGE_TARGET_WAIT_MINUTES} minutes; the case now follows the merged incident itself."
        )
        primary = own
    else:
        state.merge_wait_since = 0
    primary_id = str(primary["id"])
    holder = run.holder_of(primary_id, str(case_id), int(getattr(detail, "creation_time_unix_time_ms", 0) or 0))
    if detail.is_closed and (first_touch or state.detached) and holder:
        # SecOps moves an alert that is closed on its own into a new, closed case. The incident still has its
        # case, so closing one alert changes nothing in Vega and this case is not the incident's.
        if not state.detached:
            run.log.info(
                f"Case {case_id} holds alerts that were closed on their own; Vega incident {primary_id} stays "
                f"with case {holder} and is not resolved."
            )
        state.detached = True
        return
    state.detached = False
    if primary_id in absorbed and not state.incident_id:
        # A new case that continues the merged case of this incident: the insight posted there is on its wall.
        state.insight = state.insight or absorbed[primary_id].insight
    joining = join_duplicate_case(run, job_case, state, primary_id, ticket_incidents)
    if joining is True:
        return
    merge_incidents_in_vega(run, job_case, primary, ticket_incidents, state)
    state.incident_id = primary_id
    state.absorbed = [item for item in state.absorbed if item != primary_id]
    # While other cases of this incident are still to be merged into this one, the incident's comments
    # are not copied here: those cases bring their copies with them.
    siblings = cases_still_to_join(run, case_id, primary, state)
    if joining:
        siblings = [*siblings, str(joining)]
        run.failed_writes.append(f"merge into case {joining}")
    elif siblings:
        run.waiting_for = "other cases of its Vega incident are still being merged into it"
    for sibling in siblings:
        run.queue(sibling)
    writable = not detail.is_closed
    if state.notices or state.vega_notices:
        post_merge_notices(run, job_case, state, primary)
    # Version 1.0 had no job: its cases have no insight and, unless an analyst wrote one, no description.
    # Filling those in overwrites nothing. Its tags may be an analyst's, so none of them is taken over.
    bare = adopted and any(published_v1_alert_kind(alert) for alert in detail.alerts or [])
    if writable:
        # A case of an earlier version keeps its title, unless it now stands for another incident: the one
        # its own incident was merged into.
        sync_title(run, detail, state, primary, adopted, moved=primary_id != own_id)
        sync_description(run, job_case, state, primary, adopted)
        sync_tags(run, job_case, state, primary, adopted and not bare)
        sync_insight(run, job_case, state, primary, adopted and not bare)
        sync_entities(run, job_case, state, primary, adopted and not bare)
        sync_custom_fields(run, case_id, state, primary)
        if not siblings:
            tell_left_out_signals(run, job_case, state, primary, adopted)
    sync_comments(run, case_id, state, primary, adopted, writable and not siblings)
    sync_assignee(run, job_case, state, primary, adopted, writable)
    was_closed = detail.is_closed
    closed_now = sync_status(run, job_case, state, primary, adopted)
    if not closed_now:
        sync_priority(run, job_case, state, primary, adopted, reopened=was_closed)
    if was_closed and not closed_now:
        # Title, tags and fields are written on an open case only. Seen on a real instance: a case reopened here
        # kept the verdict of before its closure until it next changed.
        run.queue(str(case_id))
    if not run.failed_writes and writable:
        # A case first met closed is still one of an earlier version when it is opened again.
        state.adopting = False
    state.alert_count = alert_count(detail)
    entry = run.index["cases"].setdefault(str(case_id), {})
    tags = state.fields.get("tags")
    if tags is not None:
        entry["g"] = tag_mark(tags.get("s") or [])
        if tags.get("o"):
            entry["l"] = 1
        else:
            entry.pop("l", None)
    entry.update({
        "i": primary_id,
        "u": str(primary.get("lastUpdated") or ""),
        "k": comments_marker(primary),
        "c": (int(entry.get("c") or 0) or int(run.now_ms)) if closed_now else 0,
    })
    # Incidents whose alerts or whose case are part of this case, besides the one it stands for.
    guests = [
        item
        for item in dict.fromkeys((*state.separate, *state.absorbed, *state.merged_incidents, *ticket_incidents))
        if item != primary_id
    ]
    if guests:
        entry["o"] = guests
        for incident_id in guests:
            run.guest_case[incident_id] = str(case_id)
    else:
        entry.pop("o", None)
    # A case that is still to be merged into the incident's case is not the incident's case.
    if joining:
        entry["d"] = str(joining)
    else:
        entry.pop("d", None)
    # The incident has a case again: nothing says any more that its case vanished.
    run.index["gone"].pop(primary_id, None)
    holders = run.cases_of_incident.setdefault(primary_id, [])
    if str(case_id) not in holders:
        holders.append(str(case_id))
    if not closed_now and not joining:
        run.case_of_incident.setdefault(primary_id, str(case_id))


def first_incident(
    run: SyncRun, detail: CaseDetails, ticket_incidents: list[str], absorbed: dict[str, CaseSyncState]
) -> str:
    """The incident a case stands for when the job sees it for the first time.

    A case that continues merged cases stands for the incident of the
    case the analyst merged the others into, which is the one whose title
    it carries. Otherwise it is the open incident with the most alerts.
    """
    for alert in detail.alerts or []:
        # A case version 1.0 opened for an incident stands for that incident, whatever was merged into it.
        if published_v1_alert_kind(alert) == "incident":
            found = incident_ids_from_soar_alert(alert)
            if found and found[0] in ticket_incidents:
                return found[0]
    name = str(getattr(detail, "name", None) or "").strip()
    for incident_id, earlier in absorbed.items():
        if earlier.title and earlier.title == name:
            return incident_id
    still_open = [
        incident_id
        for incident_id in ticket_incidents
        if user_status(run.incident(incident_id)) not in constants.CLOSED_USER_STATUSES
    ]
    return (still_open or ticket_incidents or [""])[0]


def cases_still_to_join(run: SyncRun, case_id: int, primary: SingleJson, state: CaseSyncState) -> list[str]:
    """Open cases of the incidents that Vega merged into this case's incident and that are not merged in yet."""
    waiting: list[str] = []
    for source_id in related_incidents(primary, constants.RELATION_MERGED_FROM):
        other = run.case_of_incident.get(source_id)
        if other and other != str(case_id) and other not in run.gone and other not in waiting:
            waiting.append(other)
    for other, entry in run.index["cases"].items():
        if entry.get("d") == str(case_id) and other not in run.gone and other not in waiting:
            waiting.append(other)
    # A case SecOps does not merge into this one is not waited for.
    return [other for other in waiting if other not in state.apart]
