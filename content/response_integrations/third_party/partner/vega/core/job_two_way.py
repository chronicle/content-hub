"""What travels both ways: comments, the assignee, and open or closed."""

from __future__ import annotations

from collections import Counter
from contextlib import suppress
from typing import TYPE_CHECKING

from . import constants
from .case_content import (
    closure_note,
    incident_display_id,
    insight_fingerprint,
    reopen_note,
)
from .comment_sync import (
    came_from_secops,
    came_from_vega,
    case_comment_texts,
    case_comments_for_vega,
    comment_fingerprint,
    comment_time_ms,
    vega_comment_texts,
    vega_comments_for_case,
)
from .exceptions import NoCloseReason, mask_emails
from .job_run import STOP_ERRORS, SyncRun
from .mapping import (
    user_status,
)
from .secops_cases import (
    list_secops_users,
    read_case_comments,
    read_closing_comment,
    reopen_case,
)
from .status_sync import (
    ClosureVerdict,
    closure_comment_for_vega,
    closure_verdict,
    map_vega_verdict_to_secops_close,
)
from .sync_state import TO_SECOPS, TO_VEGA, CaseSyncState, decide
from .utils import parse_iso_timestamp

if TYPE_CHECKING:
    from TIPCommon.base.job.job_case import JobCase
    from TIPCommon.types import SingleJson


_OPEN, _CLOSED = "open", "closed"


# Syncs that wait for SecOps to say how a case was closed before its incident is resolved without a verdict.
_CLOSURE_READ_RETRIES = 2
# Later syncs, about three hours of them, on which SecOps may answer without a reason before the case counts as
# closed without one. A closing comment that cannot be read is tried for as long.
_CLOSURE_EMPTY_ANSWERS = 10
_OWED_CLOSURE = "owed_verdict"


def _note_earlier(copied: list[str], texts: list[str]) -> None:
    """Note comments from before the upgrade as dealt with. Noting them again on a later sync adds nothing:
    the same words written once more afterwards are a new comment."""
    noted = Counter(copied)
    for fingerprint, count in Counter(comment_fingerprint(text) for text in texts).items():
        copied.extend([fingerprint] * max(0, count - noted[fingerprint]))


def sync_comments(
    run: SyncRun, case_id: int, state: CaseSyncState, incident: SingleJson, adopted: bool, writable: bool
) -> None:
    try:
        rows = read_case_comments(run.soar, case_id)
    except Exception as exc:
        run.log.warn(f"Unable to read the comments of case {case_id}: {exc}")
        run.failed_writes.append("comments")
        return
    case_comments = [
        row for row in rows if isinstance(row, dict) and not (row.get("is_deleted") or row.get("isDeleted"))
    ]
    vega_comments = [row for row in incident.get("comments") or [] if isinstance(row, dict)]
    if adopted:
        # Comments that were there before the upgrade stay where they are; only new ones travel. A comment
        # written after this version started is new, also when it is what made the job look at the case.
        started = int(run.index.get("started") or 0)
        earlier_vega = [row for row in vega_comments if not started or comment_time_ms(row) <= started]
        earlier_case = [row for row in case_comments if not started or comment_time_ms(row) <= started]
        _note_earlier(state.to_case, [text for text in vega_comment_texts(earlier_vega) if not came_from_secops(text)])
        _note_earlier(state.to_vega, [text for text in case_comment_texts(earlier_case) if not came_from_vega(text)])
        if len(earlier_vega) == len(vega_comments) and len(earlier_case) == len(case_comments):
            return
    if writable:
        for fingerprint, body in vega_comments_for_case(vega_comments, case_comments, state.to_case):
            if run.out_of_time():
                run.waiting_for = run.waiting_for or "more Vega comments are still to be copied to it"
                break
            try:
                # No alert identifier: with one, SecOps puts the comment on the alert's wall, not the case's.
                run.soar.add_comment(case_id=case_id, comment=body, alert_identifier=None)
                state.to_case.append(fingerprint)
            except Exception as exc:
                run.log.warn(f"Unable to copy a Vega comment to case {case_id}: {exc}")
                run.failed_writes.append("comment to SecOps")
    two_way = run.two_way(constants.COMMENTS_BIDIRECTIONAL_PARAM_ATTR)
    for fingerprint, body in case_comments_for_vega(case_comments, vega_comments, state.to_vega):
        if not two_way:
            # Seen while the switch is off: not copied now, and not when the switch is turned on later.
            state.to_vega.append(fingerprint)
            continue
        try:
            run.vega.update_incidents({"incidentIds": [str(incident["id"])], "comment": body})
            state.to_vega.append(fingerprint)
        except STOP_ERRORS:
            raise
        except Exception as exc:
            run.log.warn(f"Unable to copy a comment of case {case_id} to Vega: {exc}")
            run.failed_writes.append("comment to Vega")


def secops_users(run: SyncRun) -> list[SingleJson]:
    if run.users is None:
        try:
            run.users = list_secops_users(run.soar)
        except Exception as exc:
            run.log.warn(f"Unable to read the SecOps users; the assignee is not synced on this run: {mask_emails(exc)}")
            run.users = []
            run.users_unavailable = True
    return run.users


def case_owner(run: SyncRun, job_case: JobCase) -> str:
    """The case owner as the job compares it: a user's email, a role (``@Tier1``), or '' for neither.

    A role has no person behind it: a case in the Tier1 queue is nobody's yet.
    """
    assigned = str(getattr(job_case.case_detail, "assigned_user", None) or "").strip()
    if not assigned or assigned.startswith("@"):
        return assigned
    for user in secops_users(run):
        # Every name assign_case may have given SecOps.
        names = [user.get(key) for key in ("userName", "displayName", "userFullName", "email", "userEmail")]
        if any(str(name or "").strip().casefold() == assigned.casefold() for name in names):
            return str(user.get("email") or user.get("userEmail") or "").strip().casefold()
    return ""


def case_assignee_email(run: SyncRun, job_case: JobCase) -> str:
    owner = case_owner(run, job_case)
    return "" if owner.startswith("@") else owner


def secops_user_for(run: SyncRun, emails: list[str]) -> tuple[str, list[str]]:
    """The first Vega assignee who is a SecOps user: the email, and the names SecOps may know the user by."""
    for email in emails:
        for user in secops_users(run):
            candidates = (user.get("email"), user.get("userName"), user.get("userEmail"))
            if any(str(item or "").strip().casefold() == email for item in candidates):
                names = [
                    str(user.get(key) or "").strip()
                    for key in ("displayName", "userFullName", "userName", "email")
                    if str(user.get(key) or "").strip()
                ]
                if names:
                    return email, list(dict.fromkeys(names))
    return "", []


def assign_case(run: SyncRun, case_id: int, names: list[str], alert_identifier: str) -> None:
    """Assign the case, trying the display name first and then the user name."""
    error: Exception | None = None
    for name in names[:3]:
        try:
            run.soar.assign_case(name, str(case_id), alert_identifier)
            return
        except Exception as exc:
            error = error or exc
    raise error or RuntimeError("no user name to assign")


def _vega_assignees(incident: SingleJson) -> list[str]:
    """The incident's assignees' emails, in the order Vega lists them: by email, not by when they were added."""
    emails: list[str] = []
    single = incident.get("assignee") if isinstance(incident.get("assignee"), dict) else None
    for item in [*(incident.get("assignees") or []), *([single] if single else [])]:
        email = str((item or {}).get("email") or "").strip().casefold() if isinstance(item, dict) else ""
        if email and email not in emails:
            emails.append(email)
    return emails


def _not_a_vega_user(error: Exception) -> bool:
    text = str(error)
    return "USER_NOT_FOUND" in text or "cannot be assigned" in text


def _is_person(owner: str) -> bool:
    return bool(owner) and not owner.startswith("@")


def sync_assignee(
    run: SyncRun, job_case: JobCase, state: CaseSyncState, incident: SingleJson, adopted: bool, writable: bool
) -> None:
    """The case owner and the incident's assignees, by what changed on each side since the last sync.

    A SecOps case has one owner, a user or a role; a Vega incident has any
    number of assignees. They are in step when the case owner is one of the
    assignees, or the case sits with a role. A new owner in SecOps takes the
    previous owner's place among the assignees; a role in its place takes
    the previous owner off and leaves the other assignees as they are. An
    assignee added in Vega since the last sync becomes the case owner (Vega
    says neither who was added last nor when, so of several added at once,
    the first in Vega's list). When the case owner is taken off the
    incident, the case goes to the first remaining assignee who is a SecOps
    user, or back to the role it came from. A change on both sides between
    two syncs: SecOps decides the owner, and the other assignees keep what
    Vega did to them.
    """
    case_id = int(job_case.case_detail.id_)
    vega = _vega_assignees(incident)
    owner = case_owner(run, job_case)
    if run.users_unavailable:
        # Without the user list the case owner cannot be told from "no owner": compare on a later run.
        return
    baseline = state.baseline("assignee")
    role = str((baseline or {}).get("r") or (owner if owner.startswith("@") else ""))
    if owner.startswith("@"):
        role = owner
    two_way = run.two_way(constants.ASSIGNEE_BIDIRECTIONAL_PARAM_ATTR)
    if baseline is None:
        if adopted or (not vega and not (_is_person(owner) and two_way)):
            # A case of an earlier version keeps both sides as they are; only later changes travel.
            state.fields["assignee"] = {"v": vega, "s": owner, "r": role}
            return
        before_vega, before_owner = ([], owner) if vega else (vega, "")
    else:
        before_vega = [str(item) for item in baseline.get("v") or []]
        before_owner = str(baseline.get("s") or "")
        if not before_owner and owner.startswith("@"):
            # Earlier builds wrote '' for a case that sat with a role.
            before_owner = owner
    owner_moved = owner != before_owner and two_way
    added = [email for email in vega if email not in before_vega]
    removed = [email for email in before_vega if email not in vega]
    wanted_vega, wanted_owner = list(vega), owner
    if owner_moved:
        wanted_vega = [email for email in vega if email != before_owner or not _is_person(before_owner)]
        if _is_person(owner) and owner not in wanted_vega:
            wanted_vega.append(owner)
    elif added or (_is_person(owner) and owner in removed):
        candidates = added or vega
        email, names = secops_user_for(run, candidates)
        if names:
            wanted_owner = email
        elif not added and role:
            wanted_owner = role
        else:
            if added:
                run.log.info(f"Case {case_id}: no SecOps user has the email of its new Vega assignee.")
            wanted_owner = owner
    if wanted_owner != owner and writable:
        names = secops_user_for(run, [wanted_owner])[1] if _is_person(wanted_owner) else [wanted_owner]
        alerts = list(job_case.case_detail.alerts or [])
        try:
            assign_case(run, case_id, names, str(getattr(alerts[0], "identifier", None) or "") if alerts else "")
            run.log.info(
                f"Case {case_id}: assigned to "
                + (
                    "the Vega assignee."
                    if _is_person(wanted_owner)
                    else f"{wanted_owner}, as the Vega incident has no assignee here."
                )
            )
        except Exception as exc:
            run.log.warn(f"Unable to assign case {case_id}: {mask_emails(exc)}")
            run.failed_writes.append("case owner")
            return
        owner = wanted_owner
    if wanted_vega != vega:
        try:
            try:
                run.vega.update_incidents({"incidentIds": [str(incident["id"])], "assigneeEmails": wanted_vega})
            except STOP_ERRORS:
                raise
            except Exception as exc:
                # Vega refuses the whole change when one email is not a Vega user. The case owner is then
                # only taken off the previous owner's place.
                if not _not_a_vega_user(exc) or owner not in wanted_vega or owner in vega:
                    raise
                run.log.info(f"Case {case_id}: its owner is not a Vega user, so the Vega incident does not get them.")
                wanted_vega = [email for email in wanted_vega if email != owner]
                if wanted_vega != vega:
                    run.vega.update_incidents({"incidentIds": [str(incident["id"])], "assigneeEmails": wanted_vega})
            run.log.info(
                f"Case {case_id}: Vega assignees updated, "
                + (f"{len(wanted_vega)} on the incident now." if wanted_vega else "nobody is on the incident now.")
            )
            vega = wanted_vega
        except STOP_ERRORS:
            raise
        except Exception as exc:
            run.log.warn(f"Unable to set the assignees of the Vega incident of case {case_id}: {exc}")
            run.failed_writes.append("assignee")
            return
    state.fields["assignee"] = {"v": vega, "s": owner, "r": role}


def resolved_since_start(run: SyncRun, incident: SingleJson) -> bool:
    """True when Vega resolved the incident after this version's job first ran."""
    resolved = parse_iso_timestamp(str(incident.get("resolvedAt") or ""))
    started = int(run.index.get("started") or 0)
    return bool(started and resolved is not None and resolved.timestamp() * 1000 > started)


def _closure_row(run: SyncRun, case_id: int | str) -> SingleJson:
    details = run.soar.get_case_closure_details([str(case_id)]) or []
    return details[0] if details and isinstance(details[0], dict) else {}


def _close_reason(row: SingleJson) -> tuple[str, str]:
    reason = str(row.get("reason") or row.get("closeReason") or "").strip()
    if not reason:
        raise NoCloseReason("SecOps gives no close reason for it")
    return reason, str(row.get("rootCause") or row.get("root_cause") or "").strip()


def _closing_comment(run: SyncRun, case_id: int | str, row: SingleJson) -> str:
    comment = str(row.get("comment") or row.get("closingComment") or "").strip()
    return comment or read_closing_comment(run.soar, case_id)


def secops_closure(run: SyncRun, job_case: JobCase) -> tuple[str, str, str | None]:
    """Reason, root cause and closing comment of a closed SecOps case. Where SecOps does not tell in time, the
    reason is "" and the comment None: Vega is owed them."""
    case_id = job_case.case_detail.id_
    row: SingleJson = {}
    reason = root_cause = ""
    comment: str | None = None
    try:
        row = _closure_row(run, case_id)
        reason, root_cause = _close_reason(row)
        comment = _closing_comment(run, case_id, row)
    except Exception as exc:
        # The close reason is the analyst's verdict and the closing comment its reasoning, and Vega takes a
        # reasoning only with the resolution. So the sync is repeated first. Where SecOps still does not tell,
        # the incident is resolved now and gets the verdict on the run that can read the reason.
        entry = run.index["retry"].setdefault(str(case_id), {"f": 0})
        entry["cr"] = int(entry.get("cr") or 0) + 1
        if entry["cr"] <= _CLOSURE_READ_RETRIES:
            raise
        if reason:
            run.log.warn(
                f"Unable to read the closing comment of case {case_id}; Vega gets the verdict now and the comment "
                f"once SecOps shows it: {exc}"
            )
        else:
            run.log.warn(
                f"Unable to read how case {case_id} was closed; its incident is resolved now and gets the verdict "
                f"once SecOps tells: {exc}"
            )
            with suppress(Exception):
                comment = _closing_comment(run, case_id, row)
    return reason, root_cause, comment


def _read_owed_closure(run: SyncRun, case_id: int, owed: SingleJson) -> tuple[str, str, str]:
    """How SecOps says the case was closed: reason, root cause, comment. Raises while an owed part is missing."""
    reason = root_cause = comment = ""
    row = _closure_row(run, case_id)
    try:
        reason, root_cause = _close_reason(row)
    except NoCloseReason:
        if "v" in owed:
            raise
    try:
        comment = _closing_comment(run, case_id, row)
    except Exception as exc:
        owed["t"] = int(owed.get("t") or 0) + 1
        if owed["t"] < _CLOSURE_EMPTY_ANSWERS:
            raise
        run.log.warn(
            f"The closing comment of case {case_id} cannot be read and does not go to Vega; it is on the wall of "
            f"the case: {exc}"
        )
    return reason, root_cause, comment


def _send_owed_closure(
    run: SyncRun,
    case_id: int,
    state: CaseSyncState,
    incident: SingleJson,
    owed: SingleJson,
) -> None:
    """Give a resolved incident what SecOps could not tell when its case was closed: the verdict (``v``, the one the
    incident had then), the closing comment (``c``), or both."""
    if "v" in owed and str(incident.get("verdict") or "") != str(owed.get("v") or ""):
        # Someone gave the incident a verdict in Vega after the close: that decision is the newer one.
        del owed["v"]
    if "v" not in owed and not owed.get("c"):
        return
    state.fields[_OWED_CLOSURE] = owed
    try:
        reason, root_cause, comment = _read_owed_closure(run, case_id, owed)
    except Exception as exc:
        if isinstance(exc, NoCloseReason):
            owed["e"] = int(owed.get("e") or 0) + 1
            if owed["e"] >= _CLOSURE_EMPTY_ANSWERS:
                run.log.warn(f"Case {case_id} was closed without a reason; its Vega incident keeps its verdict.")
                del owed["v"]
                if not owed.get("c"):
                    del state.fields[_OWED_CLOSURE]
                    return
        what = "verdict" if "v" in owed else "closing comment"
        run.log.warn(f"Still unable to read how case {case_id} was closed; its {what} is owed to Vega: {exc}")
        run.failed_writes.append(what)
        return
    payload: SingleJson = {}
    verdict: ClosureVerdict | None = None
    if "v" in owed:
        verdict = closure_verdict(
            reason=reason,
            root_cause=root_cause,
            comment=comment,
            current=str(incident.get("verdict") or ""),
        )
        # The incident is resolved already, so a verdict it keeps has no resolution left to give a reason to.
        if verdict and verdict.changes:
            payload["verdict"] = verdict.as_input()
    if owed.get("c") and comment:
        text = closure_comment_for_vega(reason=reason, root_cause=root_cause, comment=comment)
        # It is there already when Vega took it and its answer got lost.
        if comment_fingerprint(text) not in map(
            comment_fingerprint,
            vega_comment_texts(incident.get("comments") or []),
        ):
            payload["comment"] = text
    if payload:
        run.vega.update_incidents({"incidentIds": [str(incident["id"])], **payload})
        run.log.info(f"Case {case_id}: Vega incident got the {' and the '.join(payload)} of the close.")
        if verdict and verdict.changes:
            _remember_own_verdict(state, incident, verdict)
    del state.fields[_OWED_CLOSURE]


def _remember_own_verdict(state: CaseSyncState, incident: SingleJson, verdict: ClosureVerdict) -> None:
    """The verdict Vega now shows is this case's own closure: no insight repeats it if the case reopens."""
    if state.insight:
        state.insight = insight_fingerprint({
            **incident,
            "verdict": verdict.value,
            "verdictReasoning": verdict.reasoning or incident.get("verdictReasoning"),
        })


def sync_status(run: SyncRun, job_case: JobCase, state: CaseSyncState, incident: SingleJson, adopted: bool) -> bool:
    """Open and closed, both ways. Returns whether the case is closed after this sync."""
    detail = job_case.case_detail
    case_id = int(detail.id_)
    vega = _CLOSED if user_status(incident) in constants.CLOSED_USER_STATUSES else _OPEN
    secops = _CLOSED if detail.is_closed else _OPEN
    first_look = state.baseline("status") is None
    direction = decide(
        vega,
        secops,
        state.baseline("status"),
        two_way=run.two_way(constants.STATUS_BIDIRECTIONAL_PARAM_ATTR),
        # A case of an earlier version keeps its status. SecOps does not say when a case was closed, so a
        # closed case this job never recorded as open is history and resolves nothing, also when it is
        # edited later. Vega does say when an incident was resolved: after this version started is new.
        adopt=adopted and not (vega == _CLOSED and resolved_since_start(run, incident)),
        # A case closed before the job first saw it was closed by an analyst or a playbook: it stays closed.
        secops_set_before_first_sync=secops == _CLOSED,
    )
    if adopted and first_look and direction is None and vega != secops:
        # Nothing from before the job is replayed, so the two stay as they are. The log is where an
        # administrator finds them.
        name = incident_display_id(incident) or str(incident.get("id"))
        run.log.info(
            f"Out of step since before this job: case {case_id} is closed and Vega incident {name} is open. The "
            "job changes neither. Resolve the incident in Vega, or reopen the case."
            if secops == _CLOSED
            else f"Out of step since before this job: case {case_id} is open and Vega incident {name} is "
            "resolved. The job changes neither. Close the case, or reopen the incident in Vega."
        )
    owed = state.fields.pop(_OWED_CLOSURE, None)
    try:
        if owed and direction is None and vega == secops == _CLOSED:
            _send_owed_closure(run, case_id, state, incident, owed)
        elif direction == TO_SECOPS and vega == _CLOSED:
            reason, root_cause = map_vega_verdict_to_secops_close(str(incident.get("verdict") or ""))
            alerts = list(detail.alerts or [])
            merged = user_status(incident) == constants.MERGED_USER_STATUS
            run.soar.close_case(
                root_cause=root_cause,
                comment=f"{constants.COMMENT_PREFIX_VEGA} {closure_note(incident, merged=merged)}",
                reason=reason,
                case_id=case_id,
                alert_identifier=str(getattr(alerts[0], "identifier", None) or "") if alerts else None,
            )
            run.log.info(f"Case {case_id}: closed as {reason}, the Vega incident is resolved.")
            secops = _CLOSED
        elif direction == TO_SECOPS:
            reopen_case(run.soar, case_id, f"{constants.COMMENT_PREFIX_VEGA} {reopen_note(incident)}")
            run.log.info(f"Case {case_id}: reopened, the Vega incident was reopened.")
            secops = _OPEN
        elif direction == TO_VEGA and secops == _CLOSED:
            reason, root_cause, comment = secops_closure(run, job_case)
            owed = {
                **({} if reason else {"v": str(incident.get("verdict") or "")}),
                **({"c": 1} if comment is None else {}),
            }
            comment = comment or ""
            payload: SingleJson = {
                "incidentIds": [str(incident["id"])],
                "userStatus": constants.SYNC_RESOLVED_STATUS,
                "comment": closure_comment_for_vega(reason=reason, root_cause=root_cause, comment=comment),
            }
            verdict = closure_verdict(
                reason=reason, root_cause=root_cause, comment=comment, current=str(incident.get("verdict") or "")
            )
            if verdict:
                payload["verdict"] = verdict.as_input()
            run.vega.update_incidents(payload)
            outcome = (
                f"Its verdict is now {verdict.value.capitalize()}."
                if verdict and verdict.changes
                else "It keeps its verdict."
            )
            run.log.info(
                f"Case {case_id}: Vega incident resolved, the case was closed as {reason or 'unknown'}. {outcome}"
            )
            vega = _CLOSED
            if owed:
                state.fields[_OWED_CLOSURE] = owed
                run.failed_writes.append("verdict" if "v" in owed else "closing comment")
            if verdict:
                _remember_own_verdict(state, incident, verdict)
        elif direction == TO_VEGA:
            run.vega.update_incidents({
                "incidentIds": [str(incident["id"])],
                "userStatus": "OPEN",
                "comment": f"{constants.COMMENT_PREFIX_SECOPS} Case {case_id} was reopened in Google SecOps.",
            })
            run.log.info(f"Case {case_id}: Vega incident reopened, the case was reopened.")
            vega = _OPEN
    except STOP_ERRORS:
        raise
    except Exception as exc:
        run.log.warn(f"Unable to sync the status of case {case_id}: {exc}")
        run.failed_writes.append("status")
        return secops == _CLOSED
    state.record("status", vega, secops)
    return secops == _CLOSED
