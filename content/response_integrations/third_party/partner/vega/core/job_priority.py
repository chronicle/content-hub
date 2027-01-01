"""The case priority: Vega's, until someone sets another."""

from __future__ import annotations

from typing import TYPE_CHECKING

from . import constants
from .case_content import (
    case_priority,
    severity_label,
    verdict_state,
)
from .mapping import (
    priority_number,
)
from .secops_cases import (
    BY_AUTOMATION,
    BY_SYSTEM,
    priority_changes,
)

if TYPE_CHECKING:
    from TIPCommon.base.job.job_case import JobCase
    from TIPCommon.data_models import CaseDetails
    from TIPCommon.types import SingleJson

    from .job_run import SyncRun
    from .sync_state import CaseSyncState


def sync_priority(
    run: SyncRun, job_case: JobCase, state: CaseSyncState, incident: SingleJson, adopted: bool, reopened: bool
) -> None:
    """Keep the case at the priority Vega gives it, until someone decides otherwise; then keep theirs.

    The priority follows Vega's verdict and severity (see
    ``case_priority``) and nothing is ever written to Vega from it: a
    priority is how urgent the SOC finds a case, not how severe Vega
    finds the incident. A priority set by a person, a playbook or
    another script, on the case or on one of its alerts, is a decision:
    from then on that priority is the one the job keeps. SecOps itself
    sets a case to its highest alert's priority when the case is
    reopened or an alert's priority changes; the job puts the priority
    back then, Vega's or the one someone chose. Who changed a priority
    is read from the records SecOps writes on the case wall.
    """
    detail = job_case.case_detail
    case_id = int(detail.id_)
    memory = state.priority
    known = "set" in memory
    held = bool(memory.get("hold"))
    wanted = case_priority(incident)
    # What Vega's priority rests on. A case of an earlier version keeps the priority it has until this
    # changes, also when the change leaves Vega's priority where it was.
    basis = f"{verdict_state(incident)}/{severity_label(incident)}"
    kept = bool(memory.get("kept")) and basis == memory.get("basis")
    current = priority_number(getattr(detail, "priority", None))
    seen = int(memory.get("seen") or 0)
    updated = int(getattr(detail, "modification_time_unix_time_ms", 0) or 0)
    # Someone's priority stays, with one exception: Vega has found something they did not know when they
    # decided, and its priority is above the case's. That is a priority higher than it was then, or a
    # verdict that has turned Malicious since. The case goes up, and they can set it again.
    escalates = held and vega_knows_more(memory, incident, wanted)
    if (
        known
        and not reopened
        and not escalates
        and current == memory.get("set")
        and (held or basis == memory.get("basis"))
    ):
        # In step. Whatever was recorded on the wall up to now changed nothing the job keeps, so it is
        # not looked at later either: an alert whose priority was lowered below the case's, for example.
        if updated > seen:
            memory["seen"] = updated
            memory.pop("skip", None)
        if held:
            memory.update(shown_while_held(memory, incident, wanted))
        return
    try:
        changes = priority_changes(run.soar, case_id)
    except Exception as exc:
        run.log.warn(f"Unable to read who changed the priority of case {case_id}: {exc}")
        run.failed_writes.append("priority")
        return
    if changes is None:
        # A SOAR-only platform does not say who changed a priority. A priority that differs from the one
        # the job left and is not the highest alert's, which SecOps sets by itself, is someone's decision.
        someone_decided = known and not reopened and current != memory.get("set") and current != highest_alert(detail)
    else:
        # Only what was recorded after the job last looked counts.
        fresh = [
            change for change in changes if change["t"] > seen and change["by"] != BY_SYSTEM and not change["reopened"]
        ]
        # The job's own last change, when it could not be read back after it was made.
        own = [change for change in fresh if change["by"] == BY_AUTOMATION][: int(memory.get("skip") or 0)]
        # A change that left the case where the job keeps it decided nothing about the case.
        someone_decided = len(fresh) > len(own) and (not known or current != memory.get("set"))
        seen = max([seen, updated, *(change["t"] for change in changes)])
    if someone_decided:
        # They decided against what the case showed then: the priority the job last gave it.
        # What the case showed is what the job last wrote on it. A priority changed again while the job
        # was keeping one was decided against what the case showed under that one.
        shown = memory.get("vp") if held else memory.get("vw", wanted)
        verdict_shown = memory.get("vv") if held else str(memory.get("basis") or "").split("/")[0]
        memory = {
            "hold": 1,
            "set": current,
            "seen": seen,
            "vp": shown if isinstance(shown, int) else wanted,
            "vv": verdict_shown or verdict_state(incident),
        }
        run.log.info(
            f"Case {case_id}: its priority was set in SecOps to "
            f"{constants.PRIORITY_NAMES.get(current, current)}; the job keeps it there from now on."
        )
        held, known = True, True
        escalates = vega_knows_more(memory, incident, wanted)
        if not escalates:
            state.priority = memory
            return
    if adopted and not known:
        # A case an earlier version maintained keeps its priority until Vega's assessment changes.
        state.priority = {"set": current, "basis": basis, "seen": seen, "kept": 1}
        return
    if escalates:
        held = False
    target = memory.get("set", wanted) if held or kept else wanted
    unread = 0
    if current != target or reopened:
        alerts = list(detail.alerts or [])
        try:
            run.soar.change_case_priority(
                case_id=str(case_id),
                priority=target,
                alert_identifier=str(getattr(alerts[0], "identifier", None) or "") if alerts else "",
            )
        except Exception as exc:
            run.log.warn(f"Unable to set the priority of case {case_id}: {exc}")
            run.failed_writes.append("priority")
            return
        name = constants.PRIORITY_NAMES.get(target, target)
        run.log.info(
            f"Case {case_id}: priority raised to {name}: Vega's verdict is now {verdict_state(incident)} "
            f"({severity_label(incident) or 'unknown'} severity), above the priority set in SecOps."
            if escalates
            else f"Case {case_id}: priority put back to {name}, as it was set in SecOps."
            if held
            else f"Case {case_id}: priority put back to {name}, which it had before this version."
            if kept
            else f"Case {case_id}: priority set to {name}, from Vega's verdict {verdict_state(incident)} and "
            f"severity {severity_label(incident) or 'unknown'}."
        )
        if changes is not None:
            # The job's own change is on the wall now. Read back, so that it is never taken for someone
            # else's; when that fails, the next look leaves one change by a script out of the count.
            try:
                after = priority_changes(run.soar, case_id) or []
                seen = max([seen, *(change["t"] for change in after)])
            except Exception:
                unread = 1
    state.priority = {
        "set": target,
        "seen": seen,
        **({"skip": unread} if unread else {}),
        **({"hold": 1, **shown_while_held(memory, incident, wanted)} if held else {"basis": basis, "vw": wanted}),
        **({"kept": 1} if kept and not held else {}),
    }


def shown_while_held(memory: SingleJson, incident: SingleJson, wanted: int) -> SingleJson:
    """What Vega has shown on the case while someone's priority is kept: its highest priority so far, and
    whether its verdict has been Malicious. Whoever sets the priority again has seen that."""
    before = memory.get("vp")
    malicious = constants.VERDICT_MALICIOUS_LABEL
    seen_malicious = memory.get("vv") == malicious or verdict_state(incident) == malicious
    return {
        "vp": max(before, wanted) if isinstance(before, int) else wanted,
        "vv": malicious if seen_malicious else memory.get("vv") or verdict_state(incident),
    }


def vega_knows_more(memory: SingleJson, incident: SingleJson, wanted: int) -> bool:
    """True when Vega's priority is above the one someone set and rests on news they did not have."""
    chosen = memory.get("set")
    if not isinstance(chosen, int) or wanted <= chosen:
        return False
    decided_at = memory.get("vp")
    risen = isinstance(decided_at, int) and wanted > decided_at
    now_malicious = verdict_state(incident) == constants.VERDICT_MALICIOUS_LABEL
    return risen or (now_malicious and memory.get("vv") not in (None, constants.VERDICT_MALICIOUS_LABEL))


def highest_alert(detail: CaseDetails) -> int | None:
    priorities = [priority_number(getattr(alert, "priority", None)) for alert in detail.alerts or []]
    return max((priority for priority in priorities if priority is not None), default=None)
