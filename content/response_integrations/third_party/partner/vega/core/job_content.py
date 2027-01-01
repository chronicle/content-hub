"""What the job writes on a case: title, description, tags, insight, entities, custom fields."""

from __future__ import annotations

import hashlib
import json
import re
from typing import TYPE_CHECKING

from soar_sdk.SiemplifyDataModel import InsightType
from TIPCommon.rest.soar_api import (
    add_tags_to_case_in_bulk,
    remove_case_tag,
)

from . import constants
from .case_content import (
    INSIGHT_FINGERPRINT_MARK,
    build_case_description,
    build_incident_insight,
    case_title,
    has_investigation_content,
    incident_display_id,
    incident_entities,
    insight_fingerprint,
    insight_severity,
    insight_title,
    investigation_is_done,
    is_integration_tag,
    parse_alert_additional_properties,
    severity_label,
    stale_verdict_tags,
    title_name,
    verdict_state,
    verdict_tag,
)
from .exceptions import VegaBadRequestException, VegaForbiddenException
from .job_run import STOP_ERRORS, SyncRun, alert_count, anchor_alert, case_tag_names, is_incident_alert, refused
from .mapping import (
    collect_label_tags,
    pending_case_tags,
    record_name,
)
from .secops_cases import (
    set_case_custom_fields,
    set_case_description,
    set_case_title,
)
from .utils import parse_iso_timestamp

if TYPE_CHECKING:
    from TIPCommon.base.job.job_case import JobCase
    from TIPCommon.data_models import CaseDetails
    from TIPCommon.types import SingleJson

    from .sync_state import CaseSyncState


_ANALYSTS_DESCRIPTION = "analyst"
# The titles earlier versions gave a case: "Vega Incident - INC-AB12C - name" (1.0) and "INC-AB12C - name".
_EARLIER_TITLE = re.compile(r"^(Vega Incident - )?INC-[A-Z0-9]+ - ")
_MAX_ENTITIES = 100
_ENTITIES_PER_SYNC = 25


def _same_text(left: str, right: str) -> bool:
    """Whether two texts are the same once spacing and line ends are set aside: SecOps may store other line ends."""
    return " ".join(str(left).split()) == " ".join(str(right).split())


def _text_fingerprint(text: str) -> str:
    return hashlib.sha256(" ".join(str(text).split()).encode("utf-8")).hexdigest()[:16]


def sync_title(
    run: SyncRun, detail: CaseDetails, state: CaseSyncState, incident: SingleJson, adopted: bool, moved: bool = False
) -> None:
    """``[Verdict] name``: the verdict in front is Vega's and is kept current on every case.

    The name behind it is the incident's name on a case this version
    opened, and follows a rename in Vega. A name someone else gave the
    case stays: the title of a case from an earlier version, and a name
    an analyst typed. Only the verdict in front of it changes. A case of
    an earlier version that comes to stand for another incident, after a
    merge in Vega, takes that incident's name.
    """
    current = " ".join(str(detail.name or "").split())
    name_on_case = title_name(current)
    incident_id = str(incident.get("id") or "")
    if not state.title:
        # A new case of this version gets the incident's name whatever SecOps named it after. A case of
        # an earlier version keeps the name it has.
        # One that now stands for another incident, after a merge in Vega, gives up the title that
        # version wrote. A name an analyst gave it stays.
        ours = (
            not adopted
            or _same_text(name_on_case, record_name(incident))
            or (moved and bool(_EARLIER_TITLE.match(name_on_case)))
        )
    else:
        # The name is still the one the job gave the case. A state of a build that did not record whose
        # name it was holds the title the job wrote, or a marker that the name was kept.
        recorded = bool(state.title_name) or (not state.title_incident and not state.title.startswith("kept"))
        ours = recorded and _same_text(name_on_case, title_name(state.title))
        moved = bool(state.title_incident) and state.title_incident != incident_id
        if moved and not ours and _EARLIER_TITLE.match(name_on_case):
            ours = True
        # SecOps may name a case again after one of its alerts' rule generator: the detection that raised
        # the signal, or, on alerts of earlier builds, the incident's title of the time. Either is the
        # integration's name, not an analyst's.
        earlier: set[str] = set()
        for alert in detail.alerts or []:
            generator = " ".join(str(getattr(alert, "rule_generator", None) or "").split())
            if title_name(generator) != generator:
                earlier.add(title_name(generator))
            elif generator and "vega_case_priority" in parse_alert_additional_properties(
                getattr(alert, "additional_properties", None)
            ):
                # A 2.0 alert: a 1.0 case keeps the name 1.0 gave it, which is also its alerts' rule generator.
                earlier.add(generator)
        if not ours and name_on_case in earlier:
            ours = True
    expected = case_title(incident, "" if ours else name_on_case)
    if not _same_text(current, expected):
        try:
            set_case_title(run.soar, int(detail.id_), expected)
            run.log.info(f"Case {detail.id_}: title updated.")
        except Exception as exc:
            run.log.warn(f"Unable to set the title of case {detail.id_}: {exc}")
            if not refused(exc):
                run.failed_writes.append("title")
            return
    state.title = expected
    state.title_name = record_name(incident) if ours else ""
    state.title_incident = incident_id


def sync_description(
    run: SyncRun, job_case: JobCase, state: CaseSyncState, incident: SingleJson, adopted: bool
) -> None:
    """Vega's summary as the case description, renewed when Vega's conclusion changes.

    A description someone else wrote stays for good: the one a case of
    an earlier version came with, and one an analyst wrote over the
    job's. The new conclusion is then still posted as an insight.
    """
    detail = job_case.case_detail
    try:
        total = int(incident.get("alertsCount") or 0)
    except (TypeError, ValueError):
        total = 0
    shown = alert_count(detail) - sum(1 for alert in detail.alerts or [] if is_incident_alert(alert))
    expected = build_case_description(incident, signals_shown=shown, signals_total=total)
    fingerprint = _text_fingerprint(expected)
    if state.description in (fingerprint, _ANALYSTS_DESCRIPTION):
        return
    current = str(getattr(detail, "description", None) or "").strip()
    written = _text_fingerprint(current) == state.description
    in_step = _same_text(current, expected)
    if current and not in_step and (adopted or (state.description and not written)):
        state.description = _ANALYSTS_DESCRIPTION
        return
    if not in_step:
        try:
            set_case_description(run.soar, int(detail.id_), expected)
            run.log.info(f"Case {detail.id_}: description updated.")
        except Exception as exc:
            run.log.warn(f"Unable to set the description of case {detail.id_}: {exc}")
            if not refused(exc):
                run.failed_writes.append("description")
            return
    state.description = fingerprint


def sync_tags(
    run: SyncRun,
    job_case: JobCase,
    state: CaseSyncState,
    incident: SingleJson,
    claim_labels: bool,
) -> None:
    """The incident's Vega labels as case tags and the case's tags as Vega labels, plus the verdict tag.

    What travels is what changed on either side since the last sync. A
    label added in Vega becomes a tag, and a tag added in SecOps a label
    (with Sync Tags Both Ways). A removal travels only for a tag and label
    the job linked by copying one to the other: a tag an analyst had before
    the job, or added by hand while Vega had the same label, is the
    analyst's and stays. ``Vega`` and the verdict tag are the integration's
    and never become labels. A signal's labels stay on its alert.
    """
    case_id = int(job_case.case_detail.id_)
    existing = case_tag_names(job_case)
    guests = [run.incident(incident_id) for incident_id in state.separate]
    labels = collect_label_tags(incident, *(item for item in guests if item))
    verdict = verdict_tag(incident)
    # Without the tag list nothing can be said about a tag: only what is missing is added.
    listed = getattr(job_case.case_detail, "tags", None) is not None
    vega_now = {name.casefold(): name for name in labels}
    case_now = {name.casefold(): name for name in existing if not is_integration_tag(name)}
    # Tags and labels the job linked, by copying one to the other or by taking over an earlier version's
    # label tags. A link ends when either side goes.
    linked = {name.casefold() for name in state.tags}
    if claim_labels:
        linked |= set(vega_now) & set(case_now)
    baseline = state.baseline("tags")
    if baseline is None:
        # Every other tag the case has now is from before the job and stays where it is.
        vega_before, case_before = set(linked), set(case_now)
    else:
        vega_before = {str(key) for key in baseline.get("v") or []}
        # A tag change Vega has not taken yet is still a change: the case counts as it was before it.
        case_before = {str(key) for key in baseline.get("s") or []} ^ {str(key) for key in baseline.get("o") or []}
    two_way = run.two_way(constants.TAGS_BIDIRECTIONAL_PARAM_ATTR)
    to_case = [vega_now[key] for key in vega_now if key not in vega_before and key not in case_now]
    off_case = [case_now[key] for key in case_now if key in linked and key in vega_before - set(vega_now)]
    to_vega = [case_now[key] for key in case_now if key not in case_before and key not in vega_now]
    off_vega = [vega_now[key] for key in vega_now if key in linked and key in case_before - set(case_now)]
    if not listed:
        off_case, to_vega, off_vega = [], [], []
    failed = False
    kept: set[str] = set()
    for tag in dict.fromkeys([*stale_verdict_tags(existing, verdict), *off_case]):
        try:
            remove_case_tag(chronicle_soar=run.soar, case_id=case_id, tag=tag)
            case_now.pop(tag.casefold(), None)
        except Exception as exc:
            run.log.warn(f"Unable to remove tag {tag!r} from case {case_id}: {exc}")
            # Still the job's to remove on a later run.
            kept.add(tag.casefold())
            failed = True
    pending = pending_case_tags([constants.SYNC_ALERTS_TAG, *to_case, *([verdict] if verdict else [])], existing)
    if pending:
        try:
            add_tags_to_case_in_bulk(run.soar, [case_id], pending)
            run.log.info(f"Case {case_id}: added {len(pending)} tag(s).")
            case_now.update({name.casefold(): name for name in pending if not is_integration_tag(name)})
            linked |= {name.casefold() for name in pending if name.casefold() in vega_now}
        except Exception as exc:
            run.log.warn(f"Unable to add tags to case {case_id}: {exc}")
            failed = True
    owed: set[str] = set()
    if two_way and (to_vega or off_vega):
        own = {name.casefold() for name in collect_label_tags(incident)}
        attach = [name for name in to_vega if 0 < len(name) <= _MAX_LABEL_CHARS]
        detach = [name for name in off_vega if name.casefold() in own]
        written, rejected = sync_vega_labels(run, case_id, str(incident.get("id") or ""), attach, detach)
        for name, attached in written.items():
            if attached:
                vega_now[name.casefold()] = name
                linked.add(name.casefold())
            else:
                vega_now.pop(name.casefold(), None)
        owed = {name.casefold() for name in (*attach, *detach) if name not in written and name not in rejected}
        if owed and not run.labels_refused:
            failed = True
    still_linked = owed - set(case_now)
    linked = (linked & set(vega_now) & set(case_now)) | kept | still_linked
    if not failed:
        state.fields["tags"] = {"v": sorted(vega_now), "s": sorted(case_now)}
        if owed:
            state.fields["tags"]["o"] = sorted(owed)
    state.tags = [case_now[key] for key in case_now if key in linked] + [vega_now[key] for key in still_linked]
    if failed:
        run.failed_writes.append("tags")


# Vega's limit for a label's name.
_MAX_LABEL_CHARS = 100


def sync_vega_labels(
    run: SyncRun, case_id: int, incident_id: str, attach: list[str], detach: list[str]
) -> tuple[dict[str, bool], set[str]]:
    """Attach and remove Vega labels on the incident, by name.

    Returns what was written (name -> attached) and the names Vega will
    not take as a label. Every other name is still owed to Vega, and the
    caller keeps it out of the record of what is in step. Vega attaches
    only labels that exist, so a tag with no label of its name gets a new
    label. A key that may not change labels copies nothing: the job says so
    and asks Vega again after ``LABELS_RETRY_MINUTES``.
    """
    written: dict[str, bool] = {}
    rejected: set[str] = set()
    if not incident_id or run.labels_refused:
        return written, rejected
    try:
        known = run.vega_label_ids()
        for name in [name for name in attach if name.casefold() not in known]:
            try:
                created = run.vega.create_label(name)
            except (VegaForbiddenException, *STOP_ERRORS):
                raise
            except Exception as exc:
                # Another script may have created it a moment ago: the list is read again once.
                known = run.vega_label_ids(refresh=True)
                if name.casefold() in known:
                    continue
                if isinstance(exc, VegaBadRequestException):
                    rejected.add(name)
                    run.log.warn(
                        f"Vega does not take the tag {name!r} of case {case_id} as a label; it stays a tag: {exc}"
                    )
                else:
                    run.log.warn(
                        f"Unable to create the Vega label {name!r} for a tag of case {case_id}; "
                        f"it is tried again: {exc}"
                    )
                continue
            if created.get("id"):
                known[name.casefold()] = str(created["id"])
        for names, attached in ((attach, True), (detach, False)):
            batches = [[name for name in names if name.casefold() in known]]
            while batches:
                batch = batches.pop()
                if not batch:
                    continue
                try:
                    run.vega.modify_incident_labels(
                        incident_id, [known[name.casefold()] for name in batch], attach=attached
                    )
                except VegaBadRequestException as exc:
                    if len(batch) > 1:
                        # Vega refuses the whole request for one label it does not take: each goes by itself.
                        batches = [[name] for name in batch]
                        continue
                    rejected.update(batch)
                    run.log.warn(
                        f"Vega does not {'add' if attached else 'remove'} the label {batch[0]!r} "
                        f"for case {case_id}; the tag stays as it is: {exc}"
                    )
                    continue
                written.update(dict.fromkeys(batch, attached))
                run.log.info(
                    f"Case {case_id}: {len(batch)} Vega label(s) {'added to' if attached else 'removed from'} "
                    "the incident, as on the case."
                )
        run.index.pop(constants.LABELS_REFUSED_INDEX_KEY, None)
    except VegaForbiddenException as exc:
        run.labels_refused = True
        run.index[constants.LABELS_REFUSED_INDEX_KEY] = int(run.now_ms)
        run.log.warn(
            "The Vega access key may not change labels, so case tags are not copied to Vega yet. Give its role the "
            "LabelsRead and LabelsWrite permissions and they are copied within "
            f"{constants.LABELS_RETRY_MINUTES} minutes, or turn off Sync Tags Both Ways. Vega said: {exc}"
        )
    except STOP_ERRORS:
        raise
    except Exception as exc:
        run.log.warn(f"Unable to copy the tags of case {case_id} to Vega; it is tried again: {exc}")
    return written, rejected


def sync_insight(run: SyncRun, job_case: JobCase, state: CaseSyncState, incident: SingleJson, adopted: bool) -> None:
    """Post Vega's investigation as an insight when it ends, and a new one only when the verdict changes."""
    if not investigation_is_done(incident) or not has_investigation_content(incident):
        return
    fingerprint = insight_fingerprint(incident)
    if state.insight == fingerprint:
        return
    if adopted or (state.insight and not state.insight.startswith(INSIGHT_FINGERPRINT_MARK)):
        # A case of an earlier version, or one whose insight is in an earlier form: what it shows stands.
        state.insight = fingerprint
        return
    case_id = int(job_case.case_detail.id_)
    try:
        timeline = run.vega.get_all_incident_timeline(str(incident.get("id") or ""))
    except STOP_ERRORS:
        raise
    except Exception as exc:
        run.log.warn(
            f"Unable to read the attack timeline of case {case_id}'s incident; the insight goes without: {exc}"
        )
        timeline = []
    # Tied to one alert on purpose: without an alert, SecOps repeats the insight under every alert of the case.
    alert_identifier = getattr(anchor_alert(job_case, incident), "identifier", None)
    try:
        run.soar.create_case_insight_internal(
            str(case_id),
            alert_identifier,
            constants.INTEGRATION_NAME,
            insight_title(incident, state.insight),
            build_incident_insight(incident, timeline),
            "",
            insight_severity(incident),
            InsightType.General,
        )
    except Exception as exc:
        run.log.warn(f"Unable to post the insight on case {case_id}: {exc}")
        run.failed_writes.append("insight")
        return
    state.insight = fingerprint
    # An insight cannot be taken back, so its record is saved before anything else can fail.
    run.save_state(case_id, state)
    run.log.info(f"Case {case_id}: posted the Vega investigation insight.")


def sync_entities(run: SyncRun, job_case: JobCase, state: CaseSyncState, incident: SingleJson, adopted: bool) -> None:
    """The assets and indicators of Vega's investigation as entities of the case.

    An alert's events are the signal's raw events, and those often do
    not hold what the investigation found: the attacker's addresses and
    domains, the accounts involved. SecOps keeps entities on alerts, so
    they are added to one alert of the incident, the way an analyst or
    a playbook adds an entity. SecOps stores an entity it already has
    once.
    """
    if adopted or not investigation_is_done(incident) or len(state.entities) >= _MAX_ENTITIES:
        return
    missing = [
        (value, entity_type, role)
        for value, entity_type, role in incident_entities(incident)
        if f"{entity_type}:{value}".casefold() not in state.entities
    ][: min(_ENTITIES_PER_SYNC, _MAX_ENTITIES - len(state.entities))]
    anchor = anchor_alert(job_case, incident) if missing else None
    if anchor is None or not getattr(anchor, "identifier", None):
        return
    detail = job_case.case_detail
    environment = str(getattr(detail, "environment", None) or getattr(run.params, "environment_name", "") or "")
    added = 0
    for value, entity_type, role in missing:
        try:
            run.soar.add_entity_to_case(
                str(detail.id_),
                str(anchor.identifier),
                value,
                entity_type,
                False,
                False,
                False,
                False,
                {"vega_role": role, "vega_source": "Vega investigation"},
                environment,
            )
        except Exception as exc:
            if not refused(exc):
                run.log.warn(f"Unable to add an entity of Vega's investigation to case {detail.id_}: {exc}")
                run.failed_writes.append("entities")
                break
            # SecOps does not take this value as an entity of this type: it is not offered again, and the
            # values after it still are.
        else:
            added += 1
        state.entities.append(f"{entity_type}:{value}".casefold())
    if added:
        run.log.info(f"Case {detail.id_}: added {added} entit{'y' if added == 1 else 'ies'} from Vega's investigation.")


# SecOps keeps this many characters of a free-text custom field.
_FREE_TEXT_FIELD_CHARS = 1024


def _data_sources(incident: SingleJson) -> str:
    """The incident's data sources, sorted: Vega lists them in a different order each time."""
    names = sorted({str(name).strip() for name in incident.get("dataSources") or [] if str(name or "").strip()})
    text = ", ".join(names)
    return text if len(text) <= _FREE_TEXT_FIELD_CHARS else text[: _FREE_TEXT_FIELD_CHARS - 1].rsplit(", ", 1)[0] + "…"


def _scope(run: SyncRun, incident: SingleJson) -> str:
    """The incident's scope. The first one outside Global has the job create the Vega Scope field soon."""
    scope = " ".join(str(incident.get("scopeName") or "").split())
    setup = run.index.setdefault("setup", {})
    if scope and scope.casefold() != constants.GLOBAL_SCOPE.casefold() and not setup.get("scoped"):
        setup["scoped"] = 1
        # The settings check runs at the next run instead of within the hour.
        setup["t"] = 0
    return scope


def _created(incident: SingleJson) -> str:
    """When Vega created the incident, in the form a SecOps date-time field takes: epoch milliseconds.

    Seen on a real instance: an ISO 8601 time is refused with a 400.
    """
    created = parse_iso_timestamp(str(incident.get("createdAt") or ""))
    return str(int(created.timestamp() * 1000)) if created else ""


def sync_custom_fields(run: SyncRun, case_id: int, state: CaseSyncState, incident: SingleJson) -> None:
    """The incident's id, verdict and severity as case custom fields, where the instance has those fields.

    They are what a filter, a report or a playbook reads. The severity
    is Vega's own, which the case priority no longer shows by itself.
    """
    if not run.field_ids:
        return
    wanted = {
        constants.CUSTOM_FIELD_INCIDENT_ID: incident_display_id(incident),
        constants.CUSTOM_FIELD_VERDICT: verdict_state(incident),
        constants.CUSTOM_FIELD_SEVERITY: severity_label(incident),
        constants.CUSTOM_FIELD_DATA_SOURCES: _data_sources(incident),
        constants.CUSTOM_FIELD_CREATED: _created(incident),
        constants.CUSTOM_FIELD_SCOPE: _scope(run, incident),
    }
    values = {run.field_ids[name]: value for name, value in wanted.items() if value and name in run.field_ids}
    fingerprint = hashlib.sha256(json.dumps(sorted(values.items())).encode("utf-8")).hexdigest()[:16]
    if not values or state.custom_fields == fingerprint:
        return
    try:
        set_case_custom_fields(run.soar, case_id, values)
    except Exception as exc:
        if not refused(exc):
            run.log.warn(f"Unable to set the Vega custom fields of case {case_id}: {exc}")
            run.failed_writes.append("custom fields")
            return
        # SecOps refused the request itself, for example a value that is not among the options of a list
        # field an administrator defined differently. Each field is tried by itself, once; a refused value
        # is not sent again until it changes.
        names = {field_id: name for name, field_id in run.field_ids.items()}
        for field_id, value in values.items():
            try:
                set_case_custom_fields(run.soar, case_id, {field_id: value})
            except Exception as error:
                run.log.warn(
                    f"SecOps did not accept the value of custom field '{names[field_id]}' of case {case_id}: {error}"
                )
    state.custom_fields = fingerprint
