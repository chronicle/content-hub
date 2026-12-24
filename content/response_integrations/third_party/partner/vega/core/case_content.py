"""What an analyst reads on a Vega case: title, description, verdict tag and the investigation insight."""

from __future__ import annotations

import hashlib
import html
import json
import re
from typing import TYPE_CHECKING

from .constants import (
    CASE_DESCRIPTION_MAX_CHARS,
    CASE_TITLE_MAX_CHARS,
    DEVICE_PRODUCT,
    ENTITY_TYPE_INCIDENT,
    LEGACY_VERDICT_TAG_PREFIX,
    PRIORITY_MEDIUM,
    SEVERITY_TO_ALERT_PRIORITY,
    SYNC_ALERTS_TAG,
    VEGA_VERDICT_TAG_PREFIX,
    VENDOR_NAME,
    VERDICT_INVESTIGATING,
    VERDICT_NONE,
    VERDICT_PRIORITY,
)
from .mapping import record_display_id, record_name
from .utils import parse_iso_timestamp, web_link

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

# The insight holds at most this much HTML; past it the sections are shortened, then cut, from the end.
INSIGHT_MAX_CHARS = 20000
INSIGHT_SEVERITY_INFO, INSIGHT_SEVERITY_WARN, INSIGHT_SEVERITY_ERROR = 0, 1, 2
_INVESTIGATION_DONE = ("COMPLETED", "FAILED")
_NO_VERDICT = ("", "NA")
_PENDING_DESCRIPTION = (
    "Vega is still investigating this incident. Its verdict and summary appear here when the investigation ends."
)
_NO_CONCLUSION_DESCRIPTION = "Vega could not complete its investigation of this incident. Review its signals."
_MORE_SIGNALS = "Vega holds more signals for this incident than this case shows."
_HIGH_SEVERITIES = ("HIGH", "CRITICAL")
_SENTENCE_END = re.compile(r"[.!?](?=\s|$)")


def _text(value: object) -> str:
    return " ".join(str(value or "").split())


def _clip(text: str, limit: int) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[: max(limit - 1, 0)].rstrip() + "…"


def _clip_at_sentence(text: str, limit: int) -> str:
    """The longest run of whole sentences that fits; a single overlong sentence is cut at a word."""
    text = text.strip()
    if len(text) <= limit:
        return text
    ends = [match.end() for match in _SENTENCE_END.finditer(text, 0, limit)]
    if ends and ends[-1] >= limit // 3:
        return text[: ends[-1]]
    cut = text[: limit - 1]
    return (cut[: cut.rfind(" ")] if " " in cut else cut).rstrip(" ,;:") + "…"


def verdict_label(incident: SingleJson) -> str:
    """The verdict as an analyst reads it, or '' while Vega has none."""
    verdict = _text((incident or {}).get("verdict")).upper()
    return "" if verdict in _NO_VERDICT else verdict.capitalize()


def incident_link(incident: SingleJson) -> str:
    """The incident's page in Vega, when it is a web address: the case shows it as a link an analyst clicks."""
    return web_link(_text((incident or {}).get("link")))


def see_in_vega(what: str, incident: SingleJson) -> str:
    """`` See <what> in Vega: <link>`` for a note on a case, or nothing when the incident has no link."""
    link = incident_link(incident)
    return f" See {what} in Vega: {link}" if link else ""


def verdict_state(incident: SingleJson) -> str:
    """The verdict, or what stands in its place: ``Investigating`` until Vega's investigation ends, then
    ``No verdict``. This is what the case title and the Vega Verdict field show."""
    record = incident if isinstance(incident, dict) else {}
    return verdict_label(record) or (VERDICT_NONE if investigation_is_done(record) else VERDICT_INVESTIGATING)


def incident_case_title(incident: SingleJson) -> str:
    """``[Malicious] <incident name>``: the verdict first, where the case queue shows it."""
    return case_title(incident)


_TITLE_STATES = ("Malicious", "Suspicious", "Inconclusive", "Benign", VERDICT_INVESTIGATING, VERDICT_NONE)


def title_name(title: str) -> str:
    """A case title without the verdict the integration puts in front of it."""
    text = " ".join(str(title or "").split())
    for state in _TITLE_STATES:
        if text.startswith(f"[{state}] "):
            return text[len(state) + 3 :]
    return text


def case_title(incident: SingleJson, name: str = "") -> str:
    """``[Verdict] name``: the verdict in front of the incident's name, or of the name someone gave the case."""
    prefix = f"[{verdict_state(incident)}] "
    return prefix + _clip(" ".join((name or record_name(incident)).split()), CASE_TITLE_MAX_CHARS - len(prefix))


# Vega's types of assets and observables, and the SecOps entity type each becomes.
_ENTITY_TYPES = {
    "user": "USERUNIQNAME",
    "email": "USERUNIQNAME",
    "username": "USERUNIQNAME",
    "host": "HOSTNAME",
    "hostname": "HOSTNAME",
    "ip": "ADDRESS",
    "ipv4": "ADDRESS",
    "ipv6": "ADDRESS",
    "ip_address": "ADDRESS",
    "domain": "DOMAIN",
    "url": "DestinationURL",
    "hash": "FILEHASH",
    "md5": "FILEHASH",
    "sha1": "FILEHASH",
    "sha256": "FILEHASH",
}


def incident_entities(incident: SingleJson) -> list[tuple[str, str, str]]:
    """``(identifier, SecOps entity type, role)`` for the assets and indicators of Vega's investigation.

    These are what the investigation found, which a signal's raw events
    often do not hold: the attacker's addresses and domains, the accounts
    involved. A type SecOps has no entity for is left out.
    """
    record = incident if isinstance(incident, dict) else {}
    found: list[tuple[str, str, str]] = []
    for key, role in (("typedAssets", "asset"), ("typedObservables", "indicator")):
        for item in record.get(key) or []:
            if not isinstance(item, dict):
                continue
            value = _text(item.get("value"))
            entity_type = _ENTITY_TYPES.get(_text(item.get("type")).lower())
            if value and entity_type and not any(row[:2] == (value, entity_type) for row in found):
                found.append((value, entity_type, role))
    return found


def severity_label(incident: SingleJson) -> str:
    """``High``, or '' for a severity Vega does not define."""
    severity = _text((incident or {}).get("severity")).upper()
    return severity.capitalize() if severity in SEVERITY_TO_ALERT_PRIORITY else ""


def case_priority(incident: SingleJson) -> int:
    """The SecOps priority Vega gives the case: its verdict first, then its severity.

    A malicious incident is at least High and a benign one Informative,
    whatever the severity of its signals. Without a verdict the severity
    alone decides.
    """
    record = incident if isinstance(incident, dict) else {}
    severity = _text(record.get("severity")).upper()
    by_severity = VERDICT_PRIORITY.get(_text(record.get("verdict")).upper())
    if by_severity is None:
        return SEVERITY_TO_ALERT_PRIORITY.get(severity, PRIORITY_MEDIUM)
    return by_severity[0] if severity in _HIGH_SEVERITIES else by_severity[1]


def _findings(incident: SingleJson) -> list[str]:
    raw = incident.get("incidentFindings")
    if isinstance(raw, str):
        raw = [raw]
    return [_text(item) for item in raw or [] if _text(item)]


def _actions(incident: SingleJson) -> list[tuple[str, str, str]]:
    """``(name, description, action key)`` of Vega's recommended actions, in Vega's order of priority.

    An action with a key is one of Vega's response actions, run from Vega;
    one without is advice from older investigations.
    """
    actions: list[tuple[str, str, str]] = []
    for item in incident.get("recommendedActions") or []:
        if not isinstance(item, dict):
            continue
        name, description = _text(item.get("name")), _text(item.get("description"))
        if name or description:
            actions.append((name, description, _text(item.get("actionKey"))))
    return actions


def investigation_is_done(incident: SingleJson) -> bool:
    return _text((incident or {}).get("investigationStatus")).upper() in _INVESTIGATION_DONE


def has_investigation_content(incident: SingleJson) -> bool:
    record = incident if isinstance(incident, dict) else {}
    return bool(_reasoning(record) or _findings(record))


def signals_note(shown: int | None, total: int | None) -> str:
    """Says so when the case holds fewer signals than the incident has; '' when it holds them all."""
    if not shown or not total or total <= shown:
        return ""
    return f"This case shows {shown} of the incident's {total} signals; the others are in Vega."


def build_case_description(
    incident: SingleJson,
    *,
    more_signals_in_vega: bool = False,
    signals_shown: int | None = None,
    signals_total: int | None = None,
) -> str:
    """What happened, in the 1,000 characters of plain text a case description holds.

    Vega's summary cut at a sentence end, and how many of the incident's
    signals the case holds when it is not all of them. The verdict is in
    the case title; the link, the findings and the recommended actions are
    in the insight, where SecOps renders links and lists.
    """
    record = incident if isinstance(incident, dict) else {}
    summary = _text(record.get("incidentSummary"))
    counted = signals_note(signals_shown, signals_total) or (_MORE_SIGNALS if more_signals_in_vega else "")
    room = CASE_DESCRIPTION_MAX_CHARS - (len(counted) + 1 if counted else 0)
    if summary:
        first = _clip_at_sentence(summary, room)
    elif investigation_is_done(record):
        first = _NO_CONCLUSION_DESCRIPTION
    else:
        first = _PENDING_DESCRIPTION
    return "\n".join(line for line in (first, counted) if line)


def closure_note(incident: SingleJson, *, merged: bool = False) -> str:
    """The closing comment of a case that Vega closed: which incident, how it ended and why."""
    record = incident if isinstance(incident, dict) else {}
    display_id = record_display_id(record, ENTITY_TYPE_INCIDENT) or "The incident"
    if merged:
        return f"{display_id} was merged into another incident in Vega."
    verdict = verdict_label(record)
    text = f"{display_id} was resolved in Vega" + (f" as {verdict}" if verdict else "")
    reasoning = _clip_at_sentence(_text(record.get("verdictReasoning")), 400)
    return f"{text}: {reasoning}" if reasoning else f"{text}."


def reopen_note(incident: SingleJson) -> str:
    display_id = record_display_id(incident if isinstance(incident, dict) else {}, ENTITY_TYPE_INCIDENT)
    return f"{display_id or 'The incident'} was reopened in Vega."


def incident_display_id(incident: SingleJson) -> str:
    """``INC-AB12C``, or '' when Vega did not return the incident."""
    return record_display_id(incident if isinstance(incident, dict) else {}, ENTITY_TYPE_INCIDENT)


def separate_incidents_note(incidents: list[SingleJson], primary: SingleJson) -> str:
    """For the case: these incidents came with a merged case and are still separate incidents in Vega."""
    names = ", ".join(incident_display_id(incident) or str(incident.get("id") or "") for incident in incidents)
    kept = incident_display_id(primary) or "the incident of this case"
    links = " ".join(link for link in (incident_link(incident) for incident in incidents) if link)
    text = (
        f"This case now also holds the alerts of {names}, whose case was merged into it. In Vega, {names} and "
        f"{kept} are still separate incidents, and only {kept} is kept in step with this case. To continue with "
        f"one incident, merge {names} into {kept} in Vega."
    )
    return f"{text} {links}" if links else text


def merged_case_note(case_id: int | str, primary: SingleJson) -> str:
    """For the incident that stays separate in Vega: where its SecOps case went."""
    kept = incident_display_id(primary) or "another incident"
    return (
        f"The Google SecOps case of this incident was merged into case {case_id}, which follows {kept}. This "
        f"incident is no longer kept in step with Google SecOps. Merge it into {kept} to continue with one incident."
    )


def orphaned_incident_note(case_id: object) -> str:
    """For an incident whose SecOps case was merged into a case the job does not follow it in."""
    return (
        f"The Google SecOps case of this incident (case {case_id}) was merged into another case. This incident "
        "is no longer kept in step with Google SecOps."
    )


def verdict_tag(incident: SingleJson) -> str:
    label = verdict_label(incident)
    return f"{VEGA_VERDICT_TAG_PREFIX}{label}" if label else ""


def is_integration_tag(name: str) -> bool:
    """The tags the integration keeps for itself: ``Vega`` and the verdict tag. They stand for no Vega label."""
    return name.strip().casefold() == SYNC_ALERTS_TAG.casefold() or bool(stale_verdict_tags([name]))


def tag_mark(names: list[str] | set[str]) -> str:
    """A short fingerprint of a case's tags besides the integration's own."""
    keys = sorted({str(name).strip().casefold() for name in names if str(name).strip()})
    return hashlib.sha256(json.dumps(keys).encode("utf-8")).hexdigest()[:10]


def stale_verdict_tags(existing: list[str] | set[str] | None, wanted: str = "") -> list[str]:
    """Verdict tags on the case that no longer match, including the 'Vega AI:' tags of earlier versions."""
    prefixes = (VEGA_VERDICT_TAG_PREFIX.casefold(), LEGACY_VERDICT_TAG_PREFIX.casefold())
    wanted_key = wanted.strip().casefold()
    return [
        str(name).strip()
        for name in existing or []
        if str(name).strip().casefold().startswith(prefixes) and str(name).strip().casefold() != wanted_key
    ]


def insight_title(incident: SingleJson, earlier: str = "") -> str:
    """``INC-AB12C: Malicious``. A later insight says why it came: ``(was Suspicious)`` for a new verdict,
    ``(updated)`` for a new investigation that reached the same verdict.

    SecOps names Vega as the insight's source next to the title, so the title
    says which incident and what Vega concluded.
    """
    record = incident if isinstance(incident, dict) else {}
    display_id = record_display_id(record, ENTITY_TYPE_INCIDENT)
    verdict = verdict_state(record)
    title = f"{display_id}: {verdict}" if display_id else verdict
    before = fingerprint_verdict(earlier)
    if before and before.casefold() != verdict.casefold():
        title += f" (was {before})"
    elif str(earlier or "").startswith(INSIGHT_FINGERPRINT_MARK):
        title += " (updated)"
    return title


def insight_severity(incident: SingleJson) -> int:
    """The colour of the insight: red for a malicious verdict, amber for a suspicious one."""
    verdict = verdict_label(incident)
    if verdict == "Malicious":
        return INSIGHT_SEVERITY_ERROR
    return INSIGHT_SEVERITY_WARN if verdict == "Suspicious" else INSIGHT_SEVERITY_INFO


def _reasoning(incident: SingleJson) -> str:
    """Why Vega reached its verdict, or '' when it says nothing the summary does not.

    The summary is in the case description. Vega's own reasoning is the
    summary; the reasoning differs when an analyst wrote one in Vega. A
    reasoning that begins with ``Closed in Google SecOps`` is the closing
    note of this very case, written to Vega by the sync job (see
    ``status_sync.secops_closure_summary``), and is not shown back as Vega's.
    """
    reasoning = _text(incident.get("verdictReasoning"))
    if _OWN_CLOSING_NOTE.match(reasoning) or reasoning == _text(incident.get("incidentSummary")):
        return ""
    return reasoning


# The forms status_sync.secops_closure_summary writes, and nothing else that starts with the same words.
_OWN_CLOSING_NOTE = re.compile(r"Closed in Google SecOps(?: as [A-Za-z ]+)?(?: \([^)]*\))?(?::|\.$)")
# SecOps shows a link in an insight in the browser's own dark blue, which its dark theme makes unreadable.
_LINK_COLOR = "#4285F4"
_INSIGHT_LINK_MAX_CHARS = 500
# Fingerprints of this insight carry this mark. One without it was taken of an earlier form of the insight.
INSIGHT_FINGERPRINT_MARK = "4:"
# Characters per item, and items per section, from the most the insight holds down: the first that fits.
_INSIGHT_SIZES = ((None, None), (600, None), (400, 12), (240, 8), (160, 5), (100, 3))


def _timeline(events: list[SingleJson] | None) -> list[tuple[str, str]]:
    """``(time, what happened)`` for the attack timeline of Vega's investigation, oldest first."""
    rows: list[tuple[str, str]] = []
    for event in events or []:
        if not isinstance(event, dict):
            continue
        summary = _text(event.get("summary"))
        if not summary:
            continue
        stamp = parse_iso_timestamp(str(event.get("timestamp") or ""))
        rows.append((stamp.strftime("%b %d %H:%M UTC") if stamp else "", summary))
    return rows


def _list(items: list[str], limit: int | None, chars: int | None, more: str) -> str:
    shown = items if limit is None else items[:limit]
    rows = "".join(f"<li>{item if chars is None else _clip_html(item, chars)}</li>" for item in shown)
    rest = len(items) - len(shown)
    return f"<ul>{rows}</ul>" + (f"<i>{rest} more {more} in Vega.</i>" if rest > 0 else "")


def _item(head: str, text: str) -> str:
    """A list item with a bold head, such as an action's name or an event's time."""
    if head and text:
        return f"<b>{html.escape(head)}</b> {html.escape(text)}"
    return html.escape(head or text)


def _clip_html(item: str, chars: int) -> str:
    """Shorten an item of ``_item``, its bold head and its text each to ``chars``."""
    if item.startswith("<b>") and "</b>" in item:
        head, _, text = item.partition("</b>")
        return _item(_clip(html.unescape(head[len("<b>") :]), chars), _clip(html.unescape(text), chars))
    return html.escape(_clip(html.unescape(item), chars))


def build_incident_insight(incident: SingleJson, timeline: list[SingleJson] | None = None) -> str:
    """What Vega's investigation found, for the case's Insights: everything that fits in one insight.

    The link to the incident first, then Vega's reasoning where it is not
    the summary the description holds, the key findings, the response Vega
    recommends, and the attack timeline; and who created the
    incident when a person did. The verdict is in the title, the assets and
    indicators among the entities.
    """
    record = incident if isinstance(incident, dict) else {}
    link = incident_link(record)
    if len(link) > _INSIGHT_LINK_MAX_CHARS:
        link = ""
    display_id = _clip(record_display_id(record, ENTITY_TYPE_INCIDENT), 40)
    head = ""
    if link:
        target = html.escape(link, quote=True)
        label = html.escape(f"Open {display_id} in Vega" if display_id else "Open in Vega")
        head = (
            f"<p><a href='{target}' target='_blank' rel='noopener noreferrer' style='color:{_LINK_COLOR}'>"
            f"{label}</a></p>"
        )
    # Vega correlates almost every incident itself: one a person created says so.
    creator = _text(record.get("createdBy"))
    origin = f"<p>Created in Vega by {html.escape(creator)}</p>" if creator and creator.casefold() != "vega" else ""
    reasoning = _reasoning(record)
    findings = [html.escape(item) for item in _findings(record)]
    events = [_item(when, what) for when, what in _timeline(timeline)]
    response = [_item(name, description) for name, description, key in _actions(record) if key]
    advice = [_item(name, description) for name, description, key in _actions(record) if not key]
    rendered = ""
    for chars, limit in _INSIGHT_SIZES:
        parts = [head]
        if origin:
            parts.append(origin)
        if reasoning:
            parts.append(
                f"<p>{html.escape(reasoning if chars is None else _clip_at_sentence(reasoning, 4 * chars))}</p>"
            )
        if findings:
            parts.append("<b>Key findings</b>" + _list(findings, limit, chars, "findings"))
        if response:
            parts.append("<b>Recommended response (in Vega)</b>" + _list(response, limit, chars, "actions"))
        if advice:
            parts.append("<b>Suggested next steps</b>" + _list(advice, limit, chars, "steps"))
        if events:
            parts.append("<b>Attack timeline</b>" + _list(events, limit, chars, "events"))
        rendered = "<div>" + "".join(parts) + "</div>"
        if len(rendered) <= INSIGHT_MAX_CHARS:
            break
    while len(rendered) > INSIGHT_MAX_CHARS and parts:
        parts.pop()
        rendered = "<div>" + "".join(parts) + "</div>"
    return rendered


def insight_fingerprint(incident: SingleJson) -> str:
    """Changes with Vega's verdict, and with what its investigation found: ``4:<verdict>:<findings>``.

    An insight cannot be edited or removed, so a new one is posted only for
    a new conclusion: another verdict, other key findings after Vega
    investigated again (it does when signals join or an incident is merged
    into this one), or reasoning an analyst wrote in Vega. Letter case and
    spacing are not a new conclusion, and neither is a status, owner, label
    or comment change.
    """
    record = incident if isinstance(incident, dict) else {}
    found = sorted({item.casefold() for item in _findings(record)})
    reasoning = " ".join(_reasoning(record).casefold().split())
    digest = hashlib.sha256(json.dumps([found, reasoning]).encode("utf-8")).hexdigest()[:12]
    return f"{INSIGHT_FINGERPRINT_MARK}{verdict_label(record).casefold() or 'none'}:{digest}"


def fingerprint_verdict(fingerprint: str) -> str:
    """The verdict an insight fingerprint of this form was taken of, as the title shows it; '' for another form."""
    text = str(fingerprint or "")
    if not text.startswith(INSIGHT_FINGERPRINT_MARK):
        return ""
    verdict = text[len(INSIGHT_FINGERPRINT_MARK) :].split(":", 1)[0]
    return "" if verdict in ("", "none") else verdict.capitalize()


def extract_incident_id_from_ticket(ticket_id: str) -> str:
    """Parse ``Vega:incident:<incident id>[:signal:<alert id>]`` into the incident id."""
    text = str(ticket_id or "").strip()
    prefix = f"{VENDOR_NAME}:incident:"
    if not text.lower().startswith(prefix.lower()):
        return ""
    rest = text[len(prefix) :]
    return rest.split(":", 1)[0].strip()


def extract_signal_id_from_ticket(ticket_id: str) -> str:
    """Parse ``Vega:incident:<incident id>:signal:<alert id>`` into the alert id.

    Anything after the alert id is ignored.
    """
    text = str(ticket_id or "").strip()
    marker = ":signal:"
    index = text.lower().find(marker)
    if index < 0:
        return ""
    rest = text[index + len(marker) :].strip()
    return rest.split(":", 1)[0].split()[0] if rest else ""


def published_v1_alert_kind(alert: object) -> str:
    """``incident`` or ``signal`` for an alert that version 1.0 created, '' for any other alert.

    Version 1.0 gave every alert the ticket ``Vega:<Vega id>``: one alert
    for the incident itself, in the incident's case, and one per signal, in
    separate "cluster" cases or in a case of its own.
    """
    props = parse_alert_additional_properties(getattr(alert, "additional_properties", None))
    ticket = str(getattr(alert, "ticket_id", None) or props.get("ticket_id") or props.get("ticketId") or "").strip()
    prefix = f"{VENDOR_NAME}:"
    record = ticket[len(prefix) :] if ticket.lower().startswith(prefix.lower()) else ""
    if not record or ":" in record:
        return ""
    incident_id = str(props.get("vega_incident_id") or "").strip()
    return "incident" if incident_id and incident_id.lower() == record.lower() else "signal"


def parse_alert_additional_properties(raw: object) -> SingleJson:
    """An alert's additional properties arrive as a JSON string on the case overview."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def incident_ids_from_soar_alert(alert: object) -> list[str]:
    """Vega incident ids carried on one SecOps alert of a case."""
    props = parse_alert_additional_properties(getattr(alert, "additional_properties", None))
    vendor = str(getattr(alert, "device_vendor", None) or props.get("device_vendor") or "").strip()
    product = str(getattr(alert, "device_product", None) or props.get("device_product") or "").strip()
    is_vega = vendor.casefold() == VENDOR_NAME.casefold() or product.casefold() == DEVICE_PRODUCT.casefold()
    if vendor and product and not is_vega:
        return []
    found: list[str] = []
    for candidate in (
        getattr(alert, "ticket_id", None),
        # The SDK's alert object, which playbook actions get, carries the ticket id as external_id.
        getattr(alert, "external_id", None),
        getattr(alert, "alert_group_identifier", None),
        getattr(alert, "identifier", None),
        props.get("ticket_id"),
        props.get("ticketId"),
        props.get("SourceGroupingIdentifier"),
        props.get("vega_incident_id"),
    ):
        text = str(candidate or "").strip()
        incident_id = extract_incident_id_from_ticket(text)
        if not incident_id and candidate is props.get("vega_incident_id"):
            incident_id = text
        if incident_id and incident_id not in found:
            found.append(incident_id)
    return found
