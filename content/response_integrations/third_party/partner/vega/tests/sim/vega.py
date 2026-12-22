"""An in-memory Vega that answers the public API the way Vega does.

The rules it follows: inclusive ``updatedFrom``, the 30-day creation window that also applies to
lookups by id, comments that do not move ``lastUpdated``, signals shared (not
moved) by a merge, the fixed wall-clock rate-limit minute, and a throttled
request answered as a GraphQL error rather than HTTP 429.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import random
import re
import uuid
from datetime import datetime, timezone
from typing import Any

API_KEY_ID = "key-id-1"
API_KEY = "secret-1"
SESSION_SECONDS = 600
APP_ORIGIN = "https://app.vega.io"
DAY_MS = 24 * 3600 * 1000
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_iso(text: str) -> int:
    return int(datetime.fromisoformat(str(text).replace("Z", "+00:00")).timestamp() * 1000)


@dataclasses.dataclass
class Signal:
    id: str
    display_id: str
    name: str
    severity: str = "MEDIUM"
    escalated: bool = False
    status: str = "OPEN"
    created_ms: int = 0
    updated_ms: int = 0
    events: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    labels: list[str] = dataclasses.field(default_factory=list)
    test_mode: bool = False


@dataclasses.dataclass
class Incident:
    id: str
    display_id: str
    name: str
    severity: str = "HIGH"
    user_status: str = "OPEN"
    investigation_status: str = "COMPLETED"
    ai_verdict: str = "MALICIOUS"
    analyst_verdict: str | None = None
    analyst_reasoning: str = ""
    summary: str = "The account signed in from two countries within five minutes."
    findings: list[str] = dataclasses.field(default_factory=lambda: ["Impossible travel", "New device enrolled"])
    actions: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    assets: list[dict[str, str]] = dataclasses.field(default_factory=list)
    observables: list[dict[str, str]] = dataclasses.field(default_factory=list)
    signal_ids: list[str] = dataclasses.field(default_factory=list)
    labels: list[str] = dataclasses.field(default_factory=list)
    comments: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    assignees: list[str] = dataclasses.field(default_factory=list)
    data_sources: list[str] = dataclasses.field(default_factory=lambda: ["Okta"])
    timeline: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    created_by: str = "Vega"
    scope: str = "Global"
    relations: list[tuple[str, str]] = dataclasses.field(default_factory=list)
    created_ms: int = 0
    updated_ms: int = 0
    resolved_ms: int = 0
    visible: bool = True

    @property
    def verdict(self) -> str:
        return self.analyst_verdict if self.analyst_verdict is not None else self.ai_verdict


class Vega:
    """The fake Vega organization, on a clock the test moves."""

    def __init__(self, now_ms: int = 1_797_000_000_000) -> None:
        self.now_ms = now_ms
        self.incidents: dict[str, Incident] = {}
        self.signals: dict[str, Signal] = {}
        self.rate_limit_per_minute = 100
        self.logins = 0
        self.sessions: dict[str, int] = {}
        self.calls: list[tuple[int, str]] = []
        self.verdicts_received: list[dict[str, Any]] = []
        self.outage = False
        self.reject_credentials = False
        self.relations_supported = True
        # False: a Vega stack whose incidents have no scopeName yet.
        self.scope_supported = True
        # False: a Vega stack whose getAlerts does not take originType.
        self.knows_origin_filter = True
        self.nested_alerts_page = 1000
        self.failing_operations: dict[str, str] = {}
        self.refused_incident_ids: set[str] = set()
        # The emails Vega lets the key assign; None: anyone.
        self.assignable: set[str] | None = None
        # Labels the organization has, by lower-case name: (id, name). Labels on incidents are added on sight.
        self.label_catalog: dict[str, tuple[str, str]] = {}
        # False: the key's role lacks LabelsRead and LabelsWrite.
        self.labels_permitted = True
        self._random = random.Random(7)

    # ------------------------------------------------------------------ clock and data

    def advance(self, seconds: float) -> None:
        self.now_ms += int(seconds * 1000)

    def _new_id(self) -> str:
        # Version 7, like Vega's own ids: creation time first, so the text order is the creation order.
        return str(uuid.UUID(int=((self.now_ms & (2**48 - 1)) << 80) | (7 << 76) | self._random.getrandbits(76)))

    def _friendly(self, prefix: str) -> str:
        return prefix + "".join(self._random.choice(_ALPHABET) for _ in range(5))

    def add_signal(self, name: str = "Impossible travel", **fields: Any) -> Signal:
        created = fields.pop("created_ms", self.now_ms)
        signal = Signal(
            id=self._new_id(),
            display_id=self._friendly("ALRT-"),
            name=name,
            created_ms=created,
            updated_ms=created,
            **fields,
        )
        self.signals[signal.id] = signal
        return signal

    def add_incident(self, name: str = "Account takeover", signals: int = 2, **fields: Any) -> Incident:
        created = fields.pop("created_ms", self.now_ms)
        signal_fields = fields.pop("signal_fields", {})
        incident = Incident(
            id=self._new_id(),
            display_id=self._friendly("INC-"),
            name=name,
            created_ms=created,
            updated_ms=fields.pop("updated_ms", created),
            **fields,
        )
        for index in range(signals):
            signal = self.add_signal(f"{name} signal {index + 1}", created_ms=created, **signal_fields)
            signal.events = [{"user": f"user{index}@example.com", "src_ip": f"10.0.0.{index % 250}"}]
            incident.signal_ids.append(signal.id)
        self.incidents[incident.id] = incident
        return incident

    def touch(self, incident: Incident) -> None:
        incident.updated_ms = self.now_ms

    def attach_signal(self, incident: Incident, signal: Signal | None = None, **fields: Any) -> Signal:
        signal = signal or self.add_signal(f"{incident.name} late signal", **fields)
        incident.signal_ids.append(signal.id)
        self.touch(incident)
        return signal

    def add_comment(self, incident: Incident, text: str, author: str = "Dana Levi") -> None:
        # A comment does not move the incident's lastUpdated.
        incident.comments.append({"text": text, "addedBy": author, "addedAt": iso(self.now_ms), "source": None})

    def complete_investigation(self, incident: Incident, **fields: Any) -> None:
        incident.investigation_status = fields.pop("status", "COMPLETED")
        for key, value in fields.items():
            setattr(incident, key, value)
        self.touch(incident)

    def edit(self, incident: Incident, **fields: Any) -> None:
        """A change made in Vega's own UI or by its AI."""
        for key, value in fields.items():
            setattr(incident, key, value)
        self.touch(incident)

    def resolve(self, incident: Incident, analyst_verdict: str | None = None, reasoning: str = "") -> None:
        payload: dict[str, Any] = {"userStatus": "RESOLVED"}
        if analyst_verdict:
            payload["verdict"] = {"value": analyst_verdict, "reasoning": reasoning}
        self._apply_update(incident, payload, author="Dana Levi")

    def reopen(self, incident: Incident) -> None:
        self._apply_update(incident, {"userStatus": "OPEN"}, author="Dana Levi")

    def merge(self, sources: list[Incident], target: Incident | None = None, name: str = "Merged incident") -> Incident:
        """Merge in Vega's UI, into an existing incident or into a new one."""
        payload: dict[str, Any] = {"ids": [incident.id for incident in sources]}
        if target is not None:
            payload["targetId"] = target.id
        result = self._mergeIncidents("", {"input": payload}, new_name=name)
        if result["userErrors"]:
            raise ValueError(result["userErrors"])
        return self.incidents[result["incident"]["id"]]

    # ------------------------------------------------------------------ HTTP

    def _session_jwt(self) -> str:
        """A session as Vega issues it: a JWT that ends ten minutes after it was issued."""
        issued = self.now_ms // 1000
        claims = {"iat": issued, "exp": issued + SESSION_SECONDS, "n": self.logins}
        encode = lambda part: base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=")  # noqa: E731
        token = f"{encode({'alg': 'RS256'})}.{encode(claims)}.signature"
        self.sessions[token] = issued + SESSION_SECONDS
        return token

    def revoke_sessions(self) -> None:
        """Vega ends every session, as when the access key is revoked or replaced."""
        self.sessions.clear()

    def handle(
        self, path: str, headers: dict[str, str], body: dict[str, Any]
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        if self.outage:
            return 503, {"error": {"code": "Unavailable", "message": "upstream unavailable"}}, {}
        if path == "/api/v1/login_machine":
            ok = (
                not self.reject_credentials
                and headers.get("X-Vega-Key-Id") == API_KEY_ID
                and body.get("access_key") == API_KEY
            )
            if not ok:
                return 500, {"error_code_name": "INTERNAL_SERVER_ERROR", "message": "Internal server error"}, {}
            self.logins += 1
            token = self._session_jwt()
            return 200, {"error": "", "session_jwt": token, "session_max_age": self.now_ms // 1000 + 3600}, {}
        if path != "/api/v1/query":
            return 404, {"error": {"code": "NotFound", "message": "not found"}}, {}
        if self.sessions.get(str(headers.get("JWTSessionToken")), 0) <= self.now_ms // 1000:
            return 401, {"message": "Invalid token", "error_code_name": "INVALID_TOKEN"}, {}
        if headers.get("X-Vega-Key-Id") != API_KEY_ID:
            return 400, {"error": {"code": "BadRequest", "message": "X-Vega-Key-Id header is required"}}, {}
        return 200, self._graphql(str(body.get("query") or ""), body.get("variables") or {}), {}

    def requests_in_minute(self, minute: int | None = None) -> int:
        minute = self.now_ms // 60_000 if minute is None else minute
        return sum(1 for at, _ in self.calls if at // 60_000 == minute)

    def busiest_minute(self) -> int:
        counts: dict[int, int] = {}
        for at, _ in self.calls:
            counts[at // 60_000] = counts.get(at // 60_000, 0) + 1
        return max(counts.values(), default=0)

    def _graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        operation = next(
            (
                name
                for name in (
                    "modifyObjectLabels",
                    "createLabelPublic",
                    "listLabels",
                    "mergeIncidents",
                    "updateIncidents",
                    "updateAlerts",
                    "getIncidentTimeline",
                    "getAlertsEvents",
                    "getAlerts",
                    "getIncidents",
                )
                if f"{name}(" in query or f"{name} {{" in query
            ),
            "",
        )
        # The limit is a fixed wall-clock minute shared by the whole organization.
        if self.requests_in_minute() >= self.rate_limit_per_minute:
            return _error(
                "Rate limit exceeded. Please retry after a brief wait.",
                code="TooManyRequests",
                error_code="E000000085",
                error_code_name="REQUEST_RATE_LIMITED",
                retryAfter=max(1, 60 - (self.now_ms // 1000) % 60),
            )
        self.calls.append((self.now_ms, operation))
        if operation in self.failing_operations:
            return _error(self.failing_operations[operation], error_code_name="INTERNAL_SERVER_ERROR")
        if operation == "getIncidents" and "scopeName" in query and not self.scope_supported:
            return _error('Cannot query field "scopeName" on type "IncidentInfo".', code="GRAPHQL_VALIDATION_FAILED")
        if operation == "getIncidents" and "relatedIncidents" in query and not self.relations_supported:
            return _error(
                'Cannot query field "relatedIncidents" on type "IncidentInfo".', code="GRAPHQL_VALIDATION_FAILED"
            )
        handler = getattr(self, f"_{operation}", None)
        if handler is None:
            return _error(f"unknown operation in: {query[:60]}")
        result = handler(query, variables)
        if isinstance(result, dict) and "errors" in result and "data" not in result:
            return result
        return {"data": {operation: result}}

    # ------------------------------------------------------------------ queries

    def _window(self, variables: dict[str, Any], created_ms: int, updated_ms: int) -> bool:
        keys = ("from", "to", "updatedFrom", "updatedTo")
        if not any(variables.get(key) for key in keys):
            # No time argument at all: only what was created in the last 30 days, also when ids are passed.
            return created_ms >= self.now_ms - 30 * DAY_MS
        if variables.get("from") and created_ms < parse_iso(variables["from"]):
            return False
        if variables.get("to") and created_ms > parse_iso(variables["to"]):
            return False
        if variables.get("updatedFrom") and updated_ms < parse_iso(variables["updatedFrom"]):
            return False
        if variables.get("updatedTo") and updated_ms > parse_iso(variables["updatedTo"]):
            return False
        return True

    def _getIncidents(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        ids = variables.get("incidentIds")
        if ids is not None and any(not _UUID_RE.match(str(item)) for item in ids):
            return _error("Invalid request fields", error_code_name="INVALID_REQUEST_FIELDS")
        limit = int(variables.get("limit") or 100)
        offset = int(variables.get("offset") or 0)
        if not 1 <= limit <= 1000 or offset < 0:
            return _error("Invalid request fields", error_code_name="INVALID_REQUEST_FIELDS")
        found = [incident for incident in self.incidents.values() if incident.visible]
        if ids is not None:
            found = [incident for incident in found if incident.id in ids]
        display_ids = variables.get("vegaIncidentIds")
        if display_ids is not None:
            wanted = {str(item).upper() for item in display_ids}
            found = [incident for incident in found if incident.display_id.upper() in wanted]
        for key, attribute in (
            ("severities", "severity"),
            ("userStatuses", "user_status"),
            ("investigationStatuses", "investigation_status"),
            ("verdicts", "verdict"),
        ):
            if variables.get(key) is not None:
                allowed = set(variables[key])
                found = [incident for incident in found if getattr(incident, attribute) in allowed]
        found = [incident for incident in found if self._window(variables, incident.created_ms, incident.updated_ms)]
        by_updated = variables.get("sortBy") == "UPDATED_AT"
        ascending = variables.get("sortOrder") == "ASC"
        found.sort(
            key=lambda incident: (incident.updated_ms if by_updated else incident.created_ms, incident.display_id),
            reverse=not ascending,
        )
        page = found[offset : offset + limit]
        by_id = ids is not None or display_ids is not None
        return {
            "incidents": [self._incident_json(incident, full_alerts=by_id) for incident in page],
            "total": len(found),
            "limit": limit,
            "offset": offset,
            "error": None,
        }

    def _incident_json(self, incident: Incident, full_alerts: bool = True) -> dict[str, Any]:
        signal_ids = incident.signal_ids if full_alerts else incident.signal_ids[: self.nested_alerts_page]
        return {
            "id": incident.id,
            "vegaUniqueIncidentId": incident.display_id,
            "name": incident.name,
            "createdBy": incident.created_by,
            "scopeName": incident.scope,
            "createdAt": iso(incident.created_ms),
            "lastUpdated": iso(incident.updated_ms),
            "severity": incident.severity,
            "investigationStatus": incident.investigation_status,
            "userStatus": incident.user_status,
            "dataSources": list(incident.data_sources),
            "verdict": incident.verdict,
            "verdictReasoning": incident.analyst_reasoning or incident.summary,
            "assignee": {"userId": "u", "displayName": "", "email": incident.assignees[0]}
            if incident.assignees
            else None,
            "assignees": [{"userId": "", "displayName": "", "email": email} for email in incident.assignees],
            "comments": [dict(comment) for comment in incident.comments],
            "incidentSummary": incident.summary,
            "resolvedAt": iso(incident.resolved_ms) if incident.resolved_ms else None,
            "incidentFindings": list(incident.findings),
            "assets": [str(item.get("value")) for item in incident.assets],
            "observables": [str(item.get("value")) for item in incident.observables],
            "typedAssets": list(incident.assets),
            "typedObservables": list(incident.observables),
            "alertsCount": len(incident.signal_ids),
            "alerts": [
                {
                    "alertId": signal_id,
                    "name": self.signals[signal_id].name,
                    "createdAt": iso(self.signals[signal_id].created_ms),
                }
                for signal_id in signal_ids
            ],
            "recommendedActions": list(incident.actions),
            "investigationPlan": [],
            "labels": [
                {"id": self.label_id(label), "categoryId": "c", "name": label, "color": "#888", "usageCount": 1}
                for label in incident.labels
            ],
            "skills": [],
            "link": f"{APP_ORIGIN}/incidents/list/{incident.id}",
            "href": f"/incidents/list/{incident.id}",
            "relatedIncidents": [
                {
                    "id": other_id,
                    "vegaUniqueIncidentId": self.incidents[other_id].display_id,
                    "name": self.incidents[other_id].name,
                    "relation": relation,
                }
                for other_id, relation in incident.relations
            ],
        }

    def _getAlerts(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        ids = variables.get("alertIds")
        if ids is not None and any(not _UUID_RE.match(str(item)) for item in ids):
            return _error("Invalid request fields", error_code_name="INVALID_REQUEST_FIELDS")
        limit = int(variables.get("limit") or 100)
        offset = int(variables.get("offset") or 0)
        if not 1 <= limit <= 1000:
            return _error("Invalid request fields", error_code_name="INVALID_REQUEST_FIELDS")
        # originType defaults to PRODUCTION: test-mode signals are not returned unless ANY is asked for.
        origin = variables.get("originType")
        if origin is not None and not self.knows_origin_filter:
            return _error('Unknown argument "originType" on field "Query.getAlerts".')
        found = [signal for signal in self.signals.values() if origin == "ANY" or not signal.test_mode]
        if ids is not None:
            found = [signal for signal in found if signal.id in ids]
        if variables.get("hasRelatedIncidents") is not None:
            # Sent only by the published 1.0 connector (tests/upgrade_from_published); 2.0 never passes it.
            related = bool(variables["hasRelatedIncidents"])
            in_incident = {signal_id for incident in self.incidents.values() for signal_id in incident.signal_ids}
            found = [signal for signal in found if (signal.id in in_incident) == related]
        found = [signal for signal in found if self._window(variables, signal.created_ms, signal.updated_ms)]
        found.sort(key=lambda signal: (signal.created_ms, signal.display_id), reverse=True)
        page = found[offset : offset + limit]
        return {
            "alerts": [self._signal_json(signal) for signal in page],
            "total": len(found),
            "limit": limit,
            "offset": offset,
            "error": None,
        }

    def _signal_json(self, signal: Signal) -> dict[str, Any]:
        related = [
            {"incidentId": incident.id, "name": incident.name}
            for incident in sorted(self.incidents.values(), key=lambda item: item.created_ms)
            if signal.id in incident.signal_ids
        ]
        return {
            "id": signal.id,
            "vegaAlertId": signal.display_id,
            "detectionId": "det-1",
            "name": signal.name,
            "description": f"{signal.name} detected.",
            "severity": signal.severity,
            "status": signal.status,
            "assignee": None,
            "assignees": [],
            "dataSources": ["Okta"],
            "createdAt": iso(signal.created_ms),
            "updatedAt": iso(signal.updated_ms),
            "mitre": {"mitreTactics": ["Initial Access"], "mitreTechniques": ["T1078"]},
            "relatedIncidents": related,
            "detectionSource": "builtin",
            "detectionDescription": "Detects impossible travel.",
            "detectionQuery": "Okta | where ...",
            "eventCount": len(signal.events),
            "isTestMode": signal.test_mode,
            "verdict": "SUSPICIOUS",
            "verdictReasoning": None,
            "escalation": {
                "status": "ESCALATED" if signal.escalated else "NOT_ESCALATED",
                "reasoning": "",
                "determinedAt": iso(signal.created_ms),
                "incident": related[0] if related else None,
            },
            "dedupCount": 1,
            "comments": [],
            "labels": [
                {"id": label, "categoryId": "c", "name": label, "color": "#888", "usageCount": 1}
                for label in signal.labels
            ],
            "skills": [],
            "actors": [],
            "targets": [],
            "href": f"/incidents/signals/{signal.id}",
        }

    def _getAlertsEvents(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        limit = int(variables.get("limit") or 100)
        offset = int(variables.get("offset") or 0)
        ids = variables.get("alertIds") or ([variables["alertId"]] if variables.get("alertId") else [])
        if len(ids) > 10 or len(ids) * limit > 2500:
            return _error("Invalid request fields", error_code_name="INVALID_REQUEST_FIELDS")
        groups = []
        for signal_id in ids:
            signal = self.signals.get(signal_id)
            if signal is None:
                groups.append({
                    "alertId": signal_id,
                    "total": 0,
                    "results": [],
                    "error": {"code": "E18", "message": "not found"},
                })
            else:
                groups.append({
                    "alertId": signal_id,
                    "total": len(signal.events),
                    "results": signal.events[offset : offset + limit],
                    "error": None,
                })
        return {"total": None, "limit": limit, "offset": offset, "results": None, "error": None, "alerts": groups}

    def _getIncidentTimeline(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        if not _UUID_RE.match(str(variables.get("incidentId") or "")):
            return _error("Invalid request fields", error_code_name="INVALID_REQUEST_FIELDS")
        incident = self.incidents.get(str(variables["incidentId"]))
        events = list(incident.timeline) if incident else []
        offset, limit = int(variables.get("offset") or 0), int(variables.get("limit") or 100)
        page = events[offset : offset + limit]
        return {"events": page, "total": len(events), "limit": limit, "offset": offset, "error": None}

    # ------------------------------------------------------------------ labels

    def label_id(self, name: str) -> str:
        key = name.casefold()
        if key not in self.label_catalog:
            self.label_catalog[key] = (f"0000aaaa-0000-7000-8000-{len(self.label_catalog):012d}", name)
        return self.label_catalog[key][0]

    def _denied(self) -> dict[str, Any] | None:
        if self.labels_permitted:
            return None
        return _error("Access denied: missing permissions: LabelsRead", error_code_name="ACCESS_DENIED")

    def _listLabels(self, query: str, variables: dict[str, Any]) -> Any:
        for incident in self.incidents.values():
            for name in incident.labels:
                self.label_id(name)
        return self._denied() or [{"id": label_id, "name": name} for label_id, name in self.label_catalog.values()]

    def _createLabelPublic(self, query: str, variables: dict[str, Any]) -> Any:
        denied = self._denied()
        if denied:
            return denied
        name = str(variables["input"]["name"])
        if name.casefold() in self.label_catalog:
            return _error("label name is taken", error_code_name="LABELS_NAME_TAKEN")
        return {"id": self.label_id(name), "name": name}

    def _modifyObjectLabels(self, query: str, variables: dict[str, Any]) -> Any:
        denied = self._denied()
        if denied:
            return denied
        payload = variables["input"]
        if not 1 <= len(payload["labelIds"]) <= 100:
            return _error("Invalid request fields", error_code_name="INVALID_REQUEST_FIELDS")
        names = {label_id: name for label_id, name in self.label_catalog.values()}
        if any(label_id not in names for label_id in payload["labelIds"]):
            return _error("Labels not found", error_code_name="LABELS_LABEL_NOT_FOUND")
        for incident_id in payload["objectIds"]:
            incident = self.incidents[incident_id]
            for label_id in payload["labelIds"]:
                name = names[label_id]
                present = [item for item in incident.labels if item.casefold() == name.casefold()]
                if payload["action"] == "ATTACH" and not present:
                    incident.labels.append(name)
                if payload["action"] == "REMOVE":
                    incident.labels = [item for item in incident.labels if item.casefold() != name.casefold()]
            # Vega moves lastUpdated on every label request, also when nothing changed.
            incident.updated_ms = self.now_ms
        return {"objectIds": payload["objectIds"], "labelIds": payload["labelIds"], "action": payload["action"]}

    # ------------------------------------------------------------------ mutations

    def _find(self, identifier: str) -> Incident | None:
        incident = self.incidents.get(identifier)
        if incident is None:
            incident = next(
                (item for item in self.incidents.values() if item.display_id.upper() == str(identifier).upper()), None
            )
        return incident

    def _updateIncidents(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        payload = variables.get("input") or {}
        ids = payload.get("incidentIds") or []
        incidents = [self._find(item) for item in ids]
        missing = [str(item) for item, incident in zip(ids, incidents) if incident is None]
        if missing:
            return _error(
                "Resource does not exist",
                error_code_name="RESOURCE_DOES_NOT_EXISTS",
                extra_args={"error": f"incidents not found: {', '.join(missing)}"},
            )
        if any(incident.id in self.refused_incident_ids for incident in incidents):
            return _error("Internal server error", error_code_name="INTERNAL_SERVER_ERROR")
        if payload.get("userStatus") == "MERGED":
            return _error("Invalid request fields", error_code_name="INVALID_REQUEST_FIELDS")
        strangers = [
            str(email).lower()
            for email in payload.get("assigneeEmails") or []
            if self.assignable is not None and str(email).lower() not in self.assignable
        ]
        if strangers:
            return _error(
                f'user with email "{strangers[0]}" cannot be assigned in this organization',
                error_code_name="USER_NOT_FOUND",
            )
        verdict = payload.get("verdict")
        if verdict is not None and not (isinstance(verdict, dict) and verdict.get("value")):
            return _error("Field VerdictInput.value of required type IncidentVerdictPublic! was not provided.")
        if verdict is not None:
            self.verdicts_received.append(dict(verdict))
        structured = any(key in payload for key in ("userStatus", "severity", "verdict", "assigneeEmails"))
        updated = []
        for incident in incidents:
            self._apply_update(incident, payload, author="Google SecOps integration")
            if structured:
                updated.append({
                    "incidentId": incident.id,
                    "incidentName": incident.name,
                    "investigationStatus": incident.investigation_status,
                    "userStatus": incident.user_status,
                    "assignee": None,
                    "assignees": [],
                    "verdict": incident.verdict,
                    "verdictReasoning": incident.analyst_reasoning,
                    "updatedAt": iso(incident.updated_ms),
                })
        return {"incidents": updated, "errors": []}

    def _apply_update(self, incident: Incident, payload: dict[str, Any], author: str) -> None:
        structured = False
        verdict = payload.get("verdict")
        if verdict:
            incident.analyst_verdict = verdict["value"]
            if verdict.get("reasoning"):
                incident.analyst_reasoning = verdict["reasoning"]
            structured = True
        status = payload.get("userStatus")
        if status == "RESOLVED":
            if incident.user_status != "RESOLVED":
                incident.resolved_ms = self.now_ms
                for signal_id in incident.signal_ids:
                    self.signals[signal_id].status = "RESOLVED"
                    self.signals[signal_id].updated_ms = self.now_ms
            incident.user_status = "RESOLVED"
            structured = True
        elif status:
            incident.user_status = status
            incident.resolved_ms = 0
            structured = True
        if payload.get("severity"):
            incident.severity = payload["severity"]
            structured = True
        if "assigneeEmails" in payload:
            # Vega lists assignees by email, whatever order they were added in.
            incident.assignees = sorted({str(email).lower() for email in payload["assigneeEmails"] or []})
            structured = True
        if payload.get("comment"):
            incident.comments.append({
                "text": payload["comment"],
                "addedBy": author,
                "addedAt": iso(self.now_ms),
                "source": None,
            })
        if structured:
            incident.updated_ms = self.now_ms

    def _updateAlerts(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        payload = variables.get("input") or {}
        ids = payload.get("alertIds") or []
        if any(item not in self.signals for item in ids):
            return {"alerts": [], "error": {"code": "NOT_FOUND", "message": "alerts not found"}}
        for signal_id in ids:
            signal = self.signals[signal_id]
            if payload.get("severity"):
                signal.severity = payload["severity"]
            if payload.get("status"):
                signal.status = payload["status"]
            signal.updated_ms = self.now_ms
        return {"alerts": [{"id": item, "vegaAlertId": self.signals[item].display_id} for item in ids], "error": None}

    def _mergeIncidents(
        self, query: str, variables: dict[str, Any], new_name: str = "Merged incident"
    ) -> dict[str, Any]:
        payload = variables.get("input") or {}
        sources = [self._find(item) for item in payload.get("ids") or []]
        if any(source is None for source in sources):
            return {
                "incident": None,
                "userErrors": [{"code": "NOT_FOUND", "message": "incident not found", "path": ["ids"]}],
            }
        target = self._find(payload["targetId"]) if payload.get("targetId") else None
        if payload.get("targetId") and target is None:
            return {
                "incident": None,
                "userErrors": [{"code": "NOT_FOUND", "message": "target not found", "path": ["targetId"]}],
            }
        sources = [source for source in sources if target is None or source.id != target.id]
        if target is not None and target.user_status in ("RESOLVED", "MERGED"):
            return {
                "incident": None,
                "userErrors": [{"code": "INVALID_INPUT", "message": "target is closed", "path": ["targetId"]}],
            }
        if any(source.user_status == "MERGED" for source in sources):
            return {
                "incident": None,
                "userErrors": [{"code": "INVALID_INPUT", "message": "already merged", "path": ["ids"]}],
            }
        if target is None:
            target = Incident(
                id=self._new_id(),
                display_id=self._friendly("INC-"),
                name=new_name,
                investigation_status="INVESTIGATING",
                ai_verdict="NA",
                summary="",
                findings=[],
                created_ms=self.now_ms,
                updated_ms=self.now_ms,
            )
            self.incidents[target.id] = target
        for source in sources:
            # Signals are shared with the target and stay on the source.
            for signal_id in source.signal_ids:
                if signal_id not in target.signal_ids:
                    target.signal_ids.append(signal_id)
                self.signals[signal_id].updated_ms = self.now_ms
            if source.user_status != "RESOLVED":
                source.user_status = "MERGED"
            source.relations.append((target.id, "MERGED_INTO"))
            target.relations.append((source.id, "MERGED_FROM"))
            for email in source.assignees:
                if email not in target.assignees:
                    target.assignees.append(email)
            for comment in source.comments:
                target.comments.append({**comment, "text": f"From {source.display_id}: {comment['text']}"})
            source.updated_ms = self.now_ms
        target.updated_ms = self.now_ms
        return {
            "incident": {
                "id": target.id,
                "vegaUniqueIncidentId": target.display_id,
                "alertsCount": len(target.signal_ids),
                "mergedIncidentIds": [source.id for source in sources],
            },
            "userErrors": [],
        }


def _error(message: str, **extensions: Any) -> dict[str, Any]:
    return {"errors": [{"message": message, "extensions": extensions}]}
