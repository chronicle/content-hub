"""Signals of an incident that its case, at the alert limit, does not hold."""

from __future__ import annotations

from typing import TYPE_CHECKING

from TIPCommon.base.job.job_case import JobCase
from TIPCommon.data_models import CaseDataStatus

from . import constants
from .case_content import (
    incident_display_id,
    see_in_vega,
)
from .checkpoint import signal_key
from .comment_sync import (
    comment_fingerprint,
)
from .job_run import STOP_ERRORS, SyncRun, alert_count, is_not_found, signal_ids
from .utils import parse_iso_timestamp

if TYPE_CHECKING:
    from TIPCommon.data_models import CaseDetails
    from TIPCommon.types import SingleJson

    from .sync_state import CaseSyncState


# A signal that is this old and still not in its full case is not on its way there with the connector's next run.
_LEFT_OUT_AFTER_MS = 2 * 60_000
_LEFT_OUT_NAMED = 5
_IMPORTANT_SEVERITIES = ("HIGH", "CRITICAL")
# Signals outside a case that the case remembers as dealt with, by their short key.
_LEFT_OUT_MEMORY = 1200
_LEFT_OUT_BATCH = 100
_LEFT_OUT_FOLLOWED, _LEFT_OUT_UNFOLLOWED = 1, 2


def tell_left_out_signals(
    run: SyncRun, job_case: JobCase, state: CaseSyncState, incident: SingleJson, adopted: bool = False
) -> None:
    """Say on the case which important signals of its incident it does not hold.

    SecOps groups a limited number of alerts into one case; one more
    alert would start a second case for the same incident. The connector
    therefore stops at the limit, and the description counts what is
    missing. A high or critical signal, or one Vega escalated, that
    joins the incident after that must not go unnoticed, so the job
    names it in one comment with the link to the incident.

    Vega does not say when a signal joined an incident, and a signal can
    be older than the case it joins. So the job notes, the first time it
    looks at a case, which signals of the incident are outside it and
    were there when the case was opened; every other signal outside a
    full case has joined since.
    """
    detail = job_case.case_detail
    case_id = str(detail.id_)
    if state.left_out_base == _LEFT_OUT_UNFOLLOWED:
        return
    if len(detail.alerts or []) < alert_count(detail):
        # SecOps listed only a part of the case's alerts here: which signals it holds cannot be told.
        return
    if state.apart and run.case_of_incident.get(str(incident.get("id"))) not in (None, case_id):
        # Of two cases kept apart, the incident's own case speaks for both.
        return
    opened = int(getattr(detail, "creation_time_unix_time_ms", 0) or 0)
    now = int(run.now_ms)
    in_case = {signal_key(signal_id) for signal_id in signal_ids(job_case)}
    alerts_held = alert_count(detail)
    for other in list(state.apart):
        # A case SecOps did not merge into this one holds signals of the incident too, and the
        # connector counts the two as one.
        try:
            apart = run.read_case(other)
        except Exception as exc:
            if other in run.gone or is_not_found(exc):
                # Merged into this case since, or deleted: there is nothing apart any more.
                state.apart.remove(other)
                continue
            run.log.info(f"Unable to read case {other}, which holds signals of the same incident: {exc}")
            return
        if getattr(apart, "status", None) == CaseDataStatus.MERGED:
            state.apart.remove(other)
            continue
        in_case |= {signal_key(signal_id) for signal_id in signal_ids(JobCase(case_detail=apart, modification_time=0))}
        alerts_held += alert_count(apart)
    known = set(state.left_out)
    outside: dict[str, tuple[str, int]] = {}
    for stub in incident.get("alerts") or []:
        signal_id = str((stub or {}).get("alertId") or "").strip() if isinstance(stub, dict) else ""
        key = signal_key(signal_id) if signal_id else ""
        if not key or key in in_case or key in known:
            continue
        created = parse_iso_timestamp(str(stub.get("createdAt") or ""))
        outside[key] = (signal_id, int(created.timestamp() * 1000) if created else 0)
    if not state.left_out_base:
        # A case of an earlier version is taken as it is: nothing from before the upgrade is announced.
        there_at_opening = [key for key, (_signal_id, created_ms) in outside.items() if adopted or created_ms <= opened]
        if not remember_left_out(run, detail, state, incident, there_at_opening):
            return
        state.left_out_base = _LEFT_OUT_FOLLOWED
        for key in there_at_opening:
            del outside[key]
    limit = run.case_alert_limit(detail)
    if not outside or not limit or alerts_held < limit:
        return
    late: dict[str, str] = {}
    for key, (signal_id, created_ms) in outside.items():
        # A creation time ahead of the clock is a clock difference, not a reason to wait.
        if now - created_ms > _LEFT_OUT_AFTER_MS or created_ms > now:
            late[key] = signal_id
        else:
            # Too new to tell: the case is looked at again in a minute or two.
            run.waiting_for = run.waiting_for or "a signal joined its incident after the case was full"
    if not late:
        return
    keys = list(late)[:_LEFT_OUT_BATCH]
    if len(late) > len(keys):
        # One request to Vega a run: the rest is looked at on the next runs.
        run.waiting_for = run.waiting_for or "more signals outside the case are still to be looked at"
    try:
        rows = run.vega.get_alerts_by_ids([late[key] for key in keys])
    except STOP_ERRORS:
        raise
    except Exception as exc:
        run.log.warn(f"Unable to read the signals that are not in case {detail.id_}: {exc}")
        run.failed_writes.append("note about signals")
        return
    returned = {signal_key(str(row.get("id") or "")) for row in rows}
    # Vega answers an id lookup with the signals it finds and says nothing about the others.
    unread = [key for key in keys if key not in returned]
    important = [
        row
        for row in rows
        if str(row.get("severity") or "").upper() in _IMPORTANT_SEVERITIES
        or str((row.get("escalation") or {}).get("status") or "").upper() == "ESCALATED"
    ]
    if important or unread:
        named = [
            f"{str(row.get('vegaAlertId') or '').strip()} - {str(row.get('name') or 'signal').strip()} "
            f"({str(row.get('severity') or '').capitalize() or 'no severity'})".strip(" -")
            for row in important[:_LEFT_OUT_NAMED]
        ]
        more = len(important) - len(named)
        parts = []
        if important:
            parts.append(
                f"{len(important)} high-severity or escalated signal{'' if len(important) == 1 else 's'}: "
                + "; ".join(named)
                + (f"; and {more} more" if more > 0 else "")
            )
        if unread:
            parts.append(f"{len(unread)} signal{'' if len(unread) == 1 else 's'} whose details Vega did not return")
        text = (
            f"{constants.COMMENT_PREFIX_VEGA} {incident_display_id(incident) or 'The incident'} has signals "
            f"that are not in this case, which is at its limit of {limit} alerts. "
            + ". ".join(parts)
            + "."
            + see_in_vega("them", incident)
        )
        try:
            run.soar.add_comment(case_id=int(detail.id_), comment=text, alert_identifier=None)
        except Exception as exc:
            run.log.warn(f"Unable to tell case {detail.id_} about signals it does not hold: {exc}")
            run.failed_writes.append("note about signals")
            return
        # The job's own note is not a comment to copy to Vega.
        state.to_vega.append(comment_fingerprint(text))
        run.log.info(
            f"Case {detail.id_}: told about {len(important)} important and {len(unread)} unread signal(s) "
            "it does not hold."
        )
    remember_left_out(run, detail, state, incident, keys)


def remember_left_out(
    run: SyncRun, detail: CaseDetails, state: CaseSyncState, incident: SingleJson, keys: list[str]
) -> bool:
    """Note signals as outside the case and dealt with. False when the case can remember no more.

    A case remembers a limited number. Past it the job can no longer
    tell a signal that joins from one it has seen, so it says once on
    the case that it stops announcing them.
    """
    if len(state.left_out) + len(keys) <= _LEFT_OUT_MEMORY:
        state.left_out.extend(keys)
        return True
    text = (
        f"{constants.COMMENT_PREFIX_VEGA} {incident_display_id(incident) or 'The incident'} has more signals "
        f"outside this case than the integration follows for one case ({_LEFT_OUT_MEMORY}). Signals that join "
        f"it from now on are not announced here.{see_in_vega('them', incident)}"
    )
    try:
        run.soar.add_comment(case_id=int(detail.id_), comment=text, alert_identifier=None)
    except Exception as exc:
        run.log.warn(f"Unable to tell case {detail.id_} that its late signals are no longer announced: {exc}")
        run.failed_writes.append("note about signals")
        return False
    state.to_vega.append(comment_fingerprint(text))
    state.left_out = []
    state.left_out_base = _LEFT_OUT_UNFOLLOWED
    run.log.info(f"Case {detail.id_}: its incident has too many signals outside the case to follow; said so.")
    return False
