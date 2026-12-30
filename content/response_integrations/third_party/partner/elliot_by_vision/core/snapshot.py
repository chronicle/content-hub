"""Builds the case snapshot sent to Elliot: identity masking, deterministic compaction and the change fingerprint.

Nothing is cut silently: whatever compaction removes is counted in the snapshot's `omitted` block, which the
case comment repeats.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from TIPCommon.transformation import string_to_multi_value
from TIPCommon.types import SingleJson

from .constants import (
    INTEGRATION_DISPLAY_NAME,
    INTEGRATION_VERSION,
    MAX_ALERTS,
    MAX_ENTITIES,
    MAX_EVENTS_PER_ALERT,
    MAX_STRING_CHARS,
    TRIAGE_BUDGET_CHARS,
    TRIAGE_PLATFORM,
    TRIAGE_SOURCE,
)
from .intel import is_public_ip, normalise_domain

IDENTITY_ENTITY_TYPES = {"USERUNIQNAME", "USER"}
IP_ENTITY_TYPES = {"ADDRESS"}
DOMAIN_ENTITY_TYPES = {"DOMAIN", "DESTINATIONDOMAIN", "SOURCEDOMAIN"}
URL_ENTITY_TYPES = {"DestinationURL", "URL"}
# Event fields the Google SecOps alerts connector flattens onto each security event: the outcomes of the Vision
# rules naming the flagged indicator, and DNS question names (which the connector does not turn into entities).
OUTCOME_IP_KEYS = ("detection_outcomes_vision_ip",)
OUTCOME_DOMAIN_KEYS = ("detection_outcomes_vision_domain",)
DNS_QUESTION_KEY = re.compile(r"^event_network_dns_questions_\d+_name$")
IDENTITY_KEY_HINTS = ("user", "email", "mail", "upn", "account", "sid", "guid", "display_name", "displayname")
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
MAX_IDENTITIES = 150
MIN_IDENTITY_CHARS = 4
EVENT_LEVELS = (MAX_EVENTS_PER_ALERT, 10, 4, 2)
STRING_LEVELS = (MAX_STRING_CHARS, 500, 200)
ALERT_LEVELS = (MAX_ALERTS, 20, 6)


@dataclass(slots=True)
class CaseView:
    """The case as the action reads it from the SDK, in plain data."""

    case_id: str
    title: str
    priority: Any = None
    stage: str = ""
    environment: str = ""
    alerts: list[SingleJson] = field(default_factory=list)


@dataclass(slots=True)
class Omitted:
    """What the snapshot left out to stay within the budget."""

    alerts: int = 0
    events: int = 0
    duplicate_events: int = 0
    entities: int = 0
    strings_truncated: int = 0

    def any(self) -> bool:
        """Whether anything was left out."""
        return bool(self.alerts or self.events or self.entities or self.strings_truncated)

    def as_dict(self) -> dict[str, int]:
        """The counts as sent to Elliot."""
        return {
            "alerts": self.alerts,
            "events": self.events,
            "duplicate_events": self.duplicate_events,
            "entities": self.entities,
            "strings_truncated": self.strings_truncated,
        }

    def sentence(self) -> str:
        """One sentence for the comment and insight saying what was left out."""
        parts = []
        if self.alerts:
            parts.append(f"{self.alerts} alert(s)")
        if self.events:
            parts.append(f"{self.events} event(s)")
        if self.entities:
            parts.append(f"{self.entities} entit(y/ies)")
        if self.strings_truncated:
            parts.append(f"{self.strings_truncated} long value(s) shortened")
        return "Not sent to Elliot to fit the request: " + ", ".join(parts) + "." if parts else ""


# ------------------------------------------------------------------ entities


def case_entities(case: CaseView) -> list[SingleJson]:
    """The case's entities, de-duplicated by type and value."""
    seen: dict[tuple[str, str], SingleJson] = {}
    for alert in case.alerts:
        for entity in alert.get("entities") or []:
            key = (str(entity.get("entity_type") or ""), str(entity.get("identifier") or "").lower())
            if key[1] and key not in seen:
                seen[key] = entity
    return list(seen.values())


def public_ips(entities: list[SingleJson]) -> list[str]:
    """Public addresses among the entities; internal and non-routable ones are dropped."""
    values = [
        str(e.get("identifier") or "").strip().lower()
        for e in entities
        if e.get("entity_type") in IP_ENTITY_TYPES and not e.get("is_internal")
    ]
    return list(dict.fromkeys(v for v in values if is_public_ip(v)))


def domains(entities: list[SingleJson]) -> list[str]:
    """Domains among the entities, including the host of URL entities."""
    values: list[str] = []
    for entity in entities:
        if entity.get("is_internal"):
            continue
        identifier = str(entity.get("identifier") or "")
        if entity.get("entity_type") in DOMAIN_ENTITY_TYPES:
            values.append(normalise_domain(identifier))
        elif entity.get("entity_type") in URL_ENTITY_TYPES:
            values.append(normalise_domain(url_host(identifier)))
    return list(dict.fromkeys(v for v in values if v))


def infrastructure(case: CaseView) -> tuple[list[str], list[str]]:
    """Public IPs and domains of the case: its entities, then the indicators its alerts' events name.

    A detection carries its flagged indicator as an outcome (`vision_ip`, `vision_domain`) and a DNS event its
    question names; neither becomes a case entity, so they are read from the events.
    """
    entities = case_entities(case)
    ips, names = public_ips(entities), domains(entities)
    for alert in case.alerts:
        for event in alert.get("events") or []:
            for key, value in event.items():
                if key in OUTCOME_IP_KEYS:
                    ips.extend(v for v in _values(value) if is_public_ip(v))
                elif key in OUTCOME_DOMAIN_KEYS or DNS_QUESTION_KEY.match(key):
                    names.extend(normalise_domain(v) for v in _values(value))
    return list(dict.fromkeys(ips)), list(dict.fromkeys(n for n in names if n))


def _values(value: Any) -> list[str]:
    """The items of an event field: one value, or a comma-separated list (array outcomes)."""
    return [part.lower() for part in string_to_multi_value(str(value or ""))]


def url_host(url: str) -> str:
    """The host part of a URL."""
    text = url.strip()
    parsed = urllib.parse.urlparse(text if "://" in text else f"https://{text}")
    return parsed.hostname or ""


# ------------------------------------------------------------------- masking


def collect_identities(case: CaseView) -> list[str]:
    """Identity values the case knows: user entities and identity-like event fields, plus every e-mail address."""
    found: list[str] = []
    for alert in case.alerts:
        for entity in alert.get("entities") or []:
            if entity.get("entity_type") in IDENTITY_ENTITY_TYPES:
                found.append(str(entity.get("identifier") or ""))
                found.extend(_identity_values(entity.get("additional_properties") or {}))
        for event in alert.get("events") or []:
            found.extend(_identity_values(event))
        found.extend(EMAIL_PATTERN.findall(json.dumps(alert, default=str)))
    cleaned = []
    for value in found:
        text = value.strip()
        if len(text) >= MIN_IDENTITY_CHARS and not _is_number(text):
            cleaned.append(text)
    unique = list(dict.fromkeys(v.lower() for v in cleaned))
    return sorted(unique[:MAX_IDENTITIES], key=len, reverse=True)


def _identity_values(data: SingleJson) -> list[str]:
    values: list[str] = []
    for key, value in data.items():
        if not isinstance(key, str) or not any(hint in key.lower() for hint in IDENTITY_KEY_HINTS):
            continue
        if isinstance(value, str):
            values.append(value)
        elif isinstance(value, list):
            values.extend(str(v) for v in value if isinstance(v, (str, int)))
    return values


def _is_number(text: str) -> bool:
    try:
        float(text)
    except ValueError:
        return False
    return True


def mask(value: Any, identities: list[str]) -> Any:
    """Replace every known identity inside text values; keys, numbers and structure stay as they are."""
    if not identities:
        return value
    pattern = re.compile("|".join(re.escape(i) for i in identities), re.IGNORECASE)
    refs = {identity: f"identity-{n}" for n, identity in enumerate(identities, start=1)}

    def walk(item: Any) -> Any:
        if isinstance(item, str):
            return pattern.sub(lambda m: refs.get(m.group(0).lower(), "identity"), item)
        if isinstance(item, list):
            return [walk(i) for i in item]
        if isinstance(item, dict):
            return {k: walk(v) for k, v in item.items()}
        return item

    return walk(value)


# ---------------------------------------------------------------- compaction


def _clean(value: Any, max_chars: int, omitted: Omitted) -> Any:
    if isinstance(value, dict):
        cleaned = {k: _clean(v, max_chars, omitted) for k, v in value.items()}
        return {k: v for k, v in cleaned.items() if v not in (None, "", [], {})}
    if isinstance(value, list):
        cleaned_list = [_clean(v, max_chars, omitted) for v in value]
        return [v for v in cleaned_list if v not in (None, "", [], {})]
    if isinstance(value, str) and len(value) > max_chars:
        omitted.strings_truncated += 1
        return value[:max_chars] + f"... [{len(value) - max_chars} characters not sent]"
    return value


def _keep_ends(items: list[Any], keep: int) -> tuple[list[Any], int]:
    """The first and the latest items, `keep` in all; the count of the ones in between."""
    if len(items) <= keep:
        return items, 0
    head = (keep + 1) // 2
    tail = keep - head
    return items[:head] + (items[-tail:] if tail else []), len(items) - keep


def _dedupe(events: list[SingleJson]) -> tuple[list[SingleJson], int]:
    seen: set[str] = set()
    unique = []
    for event in events:
        key = json.dumps(event, sort_keys=True, default=str)
        if key not in seen:
            seen.add(key)
            unique.append(event)
    return unique, len(events) - len(unique)


def _compact_alerts(
    alerts: list[SingleJson], max_events: int, max_alerts: int, max_chars: int
) -> tuple[list[SingleJson], Omitted]:
    omitted = Omitted()
    kept, omitted.alerts = _keep_ends(alerts, max_alerts)
    result = []
    for alert in kept:
        events, duplicates = _dedupe(list(alert.get("events") or []))
        omitted.duplicate_events += duplicates
        events, dropped = _keep_ends(events, max_events)
        omitted.events += dropped
        result.append(
            _clean({**alert, "events": events, "events_total": len(alert.get("events") or [])}, max_chars, omitted)
        )
    return result, omitted


# ------------------------------------------------------------------ snapshot


def detection_id(case_id: str) -> str:
    """The detection id Elliot stores the case under."""
    return f"google-secops-case-{case_id}"


def build_snapshot(case: CaseView, history: list[SingleJson]) -> tuple[SingleJson, Omitted]:
    """The case as sent to Elliot: identities masked, within the budget, with what was left out."""
    entities = case_entities(case)
    identities = collect_identities(case)
    entity_rows = [
        {"type": e.get("entity_type"), "value": e.get("identifier"), "internal": bool(e.get("is_internal"))}
        for e in entities
    ]
    entity_rows, entities_dropped = _keep_ends(entity_rows, MAX_ENTITIES)
    alerts = [_alert_row(alert) for alert in case.alerts]
    public_ips, domain_names = infrastructure(case)
    payload: SingleJson = {}
    omitted = Omitted()
    for max_events, max_chars, max_alerts in _levels():
        compacted, omitted = _compact_alerts(alerts, max_events, max_alerts, max_chars)
        omitted.entities = entities_dropped
        payload = {
            "id": detection_id(case.case_id),
            "detection_id": detection_id(case.case_id),
            "name": case.title,
            "source": TRIAGE_SOURCE,
            "platform": TRIAGE_PLATFORM,
            "detection": _summary(case, compacted),
            "case": {
                "id": case.case_id,
                "title": case.title,
                "priority": case.priority,
                "stage": case.stage,
                "environment": case.environment,
                "alert_count": len(case.alerts),
            },
            "alerts": compacted,
            "entities": entity_rows,
            "entity_counts": {
                "total": len(entities),
                "public_ips": len(public_ips),
                "domains": len(domain_names),
            },
            "previous_assessments": history,
            "omitted": omitted.as_dict(),
            "truncated": omitted.any(),
            "integration": {"name": INTEGRATION_DISPLAY_NAME, "version": INTEGRATION_VERSION},
        }
        payload = mask(payload, identities)
        if len(json.dumps(payload, default=str)) <= TRIAGE_BUDGET_CHARS:
            break
    return payload, omitted


def _levels() -> list[tuple[int, int, int]]:
    levels = [(e, STRING_LEVELS[0], ALERT_LEVELS[0]) for e in EVENT_LEVELS]
    levels += [(EVENT_LEVELS[-1], s, ALERT_LEVELS[0]) for s in STRING_LEVELS[1:]]
    levels += [(EVENT_LEVELS[-1], STRING_LEVELS[-1], a) for a in ALERT_LEVELS[1:]]
    return levels


def _alert_row(alert: SingleJson) -> SingleJson:
    return {
        "name": alert.get("name"),
        "rule": alert.get("rule_generator"),
        "product": alert.get("product"),
        "vendor": alert.get("vendor"),
        "severity": alert.get("severity"),
        "start_time": alert.get("start_time"),
        "end_time": alert.get("end_time"),
        "description": alert.get("description"),
        "external_id": alert.get("external_id"),
        "events": list(alert.get("events") or []),
    }


def _summary(case: CaseView, alerts: list[SingleJson]) -> str:
    lines = [
        f"Google SecOps case {case.case_id}: {case.title}",
        f"Priority: {case.priority}. Alerts: {len(case.alerts)}.",
    ]
    for alert in alerts:
        lines.append(
            f"- {alert.get('name') or 'alert'} [{alert.get('product') or ''}, severity {alert.get('severity') or ''}, "
            f"rule {alert.get('rule') or ''}, {alert.get('start_time') or ''} to {alert.get('end_time') or ''}]"
        )
    return "\n".join(lines)


# --------------------------------------------------------------- fingerprint


def fingerprint(case: CaseView) -> SingleJson:
    """The rules, public infrastructure and severity that decide whether the case changed materially."""
    ips, names = infrastructure(case)
    rules = {str(a.get("rule_generator") or a.get("name") or "") for a in case.alerts}
    severities = [s for s in (_number(a.get("severity")) for a in case.alerts) if s is not None]
    return {
        "rules": sorted(r for r in rules if r),
        "entities": sorted(set(ips) | set(names)),
        "severity": max(severities) if severities else 0,
    }


def _number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def material_change(previous: SingleJson | None, current: SingleJson) -> list[str]:
    """Reasons to re-triage; empty when nothing material changed since the stored fingerprint."""
    if not previous:
        return ["first assessment"]
    reasons = []
    new_rules = set(current.get("rules") or []) - set(previous.get("rules") or [])
    new_entities = set(current.get("entities") or []) - set(previous.get("entities") or [])
    if new_rules:
        reasons.append(f"{len(new_rules)} new rule(s)")
    if new_entities:
        reasons.append(f"{len(new_entities)} new entit(y/ies)")
    if (_number(current.get("severity")) or 0) > (_number(previous.get("severity")) or 0):
        reasons.append("higher severity")
    return reasons
