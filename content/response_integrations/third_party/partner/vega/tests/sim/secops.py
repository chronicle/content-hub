"""An in-memory Google SecOps SOAR: alert grouping, cases, and the calls the Sync Cases job makes.

Behaviour that could not be confirmed on a live instance is a switch here,
set to the case that is hardest on the integration: SecOps accepts a repeated
alert id, raises a case's priority when a higher-priority alert joins, and
refuses writes on a closed case.

Seen on a real instance and modelled here: a new case has the priority of
its alerts; SecOps sets a case to its highest alert's priority when the case
is reopened or an alert's priority is written; every priority change is
recorded on the case wall with its author (SecOps itself, "Siemplify
automation" for any script, playbook or API client, a user id for a person);
custom field values are checked against a list field's options.
"""

from __future__ import annotations

import dataclasses
import json
from typing import TYPE_CHECKING, Any

from TIPCommon.data_models import CaseDetails

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

    from vega.tests.sim.vega import Vega

CLOSE_REASONS = ("Malicious", "NotMalicious", "Maintenance", "Inconclusive")
OPEN, CLOSED, MERGED = 1, 2, 4
BY_SYSTEM, BY_AUTOMATION, BY_PERSON = "system", "automation", "person"


@dataclasses.dataclass
class Alert:
    identifier: str
    name: str
    rule_generator: str
    ticket_id: str
    grouping_id: str
    priority: int
    description: str
    source_url: str
    extensions: SingleJson
    events: list[SingleJson]
    case_id: int
    created_ms: int
    # What the alert package says beyond the SDK's own fields.
    severity: str = ""
    # Entities added to the alert after ingestion, as (identifier, type, properties).
    entities: list[tuple[str, str, SingleJson]] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class Case:
    id: int
    name: str
    environment: str
    created_ms: int
    updated_ms: int
    priority: int = -1
    status: int = OPEN
    description: str = ""
    assignee: str = "@Tier1"
    tags: list[str] = dataclasses.field(default_factory=list)
    alerts: list[Alert] = dataclasses.field(default_factory=list)
    comments: list[SingleJson] = dataclasses.field(default_factory=list)
    insights: list[SingleJson] = dataclasses.field(default_factory=list)
    closure: dict[str, str] = dataclasses.field(default_factory=dict)
    merged_into: int | None = None
    # The PRIORITY_CHANGED records of the case wall: when, by whom, and whether it followed a reopening.
    priority_log: list[SingleJson] = dataclasses.field(default_factory=list)
    custom_fields: dict[int, str] = dataclasses.field(default_factory=dict)

    @property
    def is_open(self) -> bool:
        return self.status == OPEN


class SecOpsError(Exception):
    """SecOps refused the request."""


class SecOps:
    def __init__(self, vega: Vega, *, environment: str = "Default Environment") -> None:
        self._vega = vega
        self.environment = environment
        self.cases: dict[int, Case] = {}
        self.grouping_rule = True
        # False: an administrator set the rule for product Vega to group another way (by entities).
        self.grouping_by_source_id = True
        self.tag_rule = True
        # False: the instance's settings cannot be read or changed through the API (a SOAR-only platform).
        self.settings_api = True
        # Custom field definitions by name: id, and the options of a list field. None: the platform has none.
        self.custom_field_definitions: dict[str, SingleJson] | None = {}
        # False: a SOAR-only platform, which does not say who changed a priority.
        self.wall_readable = True
        self.max_alerts_per_case = 30
        self.case_name_from = "rule_generator"
        self.raise_priority_with_alerts = True
        self.reopen_closed_on_grouping = False
        self.merge_api_available = True
        # Two things Google's documentation leaves open about a case merge. The defaults are the plain reading;
        # tests switch them to cover the other one.
        self.merge_creates_new_case = False
        # A real instance deletes a case that is merged away (404) and records the merge on the surviving case.
        self.merged_cases_readable = False
        self.merges_recorded = True
        # Not tried on a real instance: whether a merge may put more alerts into a case than SecOps groups
        # into one. True: SecOps refuses such a merge.
        self.merge_refuses_over_limit = False
        self.case_context: dict[tuple[str, str], Any] = {}
        # Context type 0: what every script of an integration reads and writes alike.
        self.global_context: dict[tuple[str, str], Any] = {}
        self.job_context: dict[tuple[str, str], Any] = {}
        self.connector_context: dict[tuple[str, str], Any] = {}
        self.users = [
            {
                "userName": "u-dana",
                "displayName": "Dana Levi",
                "email": "dana@example.com",
                "firstName": "Dana",
                "lastName": "Levi",
                "accountState": 1,
            },
            {
                "userName": "u-omar",
                "displayName": "Omar Haddad",
                "email": "omar@example.com",
                "firstName": "Omar",
                "lastName": "Haddad",
                "accountState": 1,
            },
        ]
        self.calls: list[str] = []
        self.failing: set[str] = set()
        # What the SDK answers a script that reads the configuration of an integration instance, by integration.
        self.integration_configuration: dict[str, SingleJson] = {}
        # The integration instances by environment, as SecOps lists them: environment name -> instance identifier.
        self.integration_instances: dict[str, str] = {}
        # False: a SOAR-only platform, where a case's alert list ends at 50.
        self.alerts_paged = True
        self._next_case = 1000
        self._next_alert = 1

    @property
    def now_ms(self) -> int:
        return self._vega.now_ms

    def _call(self, name: str) -> None:
        self.calls.append(name)
        if name in self.failing:
            raise SecOpsError(f"{name} failed")

    def _case(self, case_id: Any) -> Case:
        case = self.cases.get(int(case_id))
        if case is None:
            raise SecOpsError(f"case {case_id} not found")
        return case

    def _touch(self, case: Case) -> None:
        case.updated_ms = max(self.now_ms, case.updated_ms + 1)

    def _set_priority(self, case: Case, priority: int, by: str, *, reopened: bool = False) -> None:
        """Change a case's priority the way SecOps does: with a record of who did it on the case wall."""
        if int(priority) == case.priority:
            return
        case.priority = int(priority)
        case.priority_log.append({"t": self.now_ms, "by": by, "reopened": reopened})

    def _inherit_priority(self, case: Case, by: str = BY_SYSTEM, *, reopened: bool = False) -> None:
        if case.alerts:
            self._set_priority(case, max(int(alert.priority) for alert in case.alerts), by, reopened=reopened)

    # ------------------------------------------------------------------ ingestion

    def ingest(self, alert_infos: list[Any]) -> list[Alert]:
        """What SecOps does with a connector's alerts: group them into cases."""
        created: list[Alert] = []
        for info in alert_infos:
            grouping_id = str(info.source_grouping_identifier or "")
            case = None
            if self.grouping_rule and self.grouping_by_source_id and grouping_id:
                for candidate in sorted(self.cases.values(), key=lambda item: item.id):
                    holds = any(alert.grouping_id == grouping_id for alert in candidate.alerts)
                    if not holds or candidate.status == MERGED:
                        continue
                    if candidate.status == CLOSED:
                        if self.reopen_closed_on_grouping:
                            candidate.status = OPEN
                        else:
                            continue
                    if len(candidate.alerts) < self.max_alerts_per_case:
                        case = candidate
                        break
            if case is None:
                self._next_case += 1
                case = Case(
                    id=self._next_case,
                    name=str(info.rule_generator if self.case_name_from == "rule_generator" else info.name),
                    environment=str(info.environment or self.environment),
                    created_ms=self.now_ms,
                    updated_ms=self.now_ms,
                    tags=["Vega"] if self.tag_rule else [],
                )
                self.cases[case.id] = case
            alert = Alert(
                identifier=f"{info.name}_{self._next_alert:06d}",
                name=str(info.name),
                rule_generator=str(info.rule_generator),
                ticket_id=str(info.ticket_id),
                grouping_id=grouping_id,
                priority=int(info.priority),
                description=str(info.description or ""),
                source_url=str(getattr(info, "source_system_url", "") or ""),
                extensions=dict(info.extensions or {}),
                events=list(info.events or []),
                case_id=case.id,
                created_ms=self.now_ms,
                severity=str(getattr(info, "severity", "") or ""),
            )
            self._next_alert += 1
            case.alerts.append(alert)
            if len(case.alerts) == 1 and not case.priority_log:
                case.priority = alert.priority
            elif self.raise_priority_with_alerts and alert.priority > case.priority:
                self._set_priority(case, alert.priority, BY_SYSTEM)
            self._touch(case)
            created.append(alert)
        return created

    # ------------------------------------------------------------------ views for assertions

    def open_cases(self) -> list[Case]:
        return [case for case in self.cases.values() if case.status == OPEN]

    def live_cases(self) -> list[Case]:
        return [case for case in self.cases.values() if case.status != MERGED]

    def cases_of(self, incident_id: str) -> list[Case]:
        return [
            case
            for case in self.live_cases()
            if any(f"Vega:incident:{incident_id}" in alert.ticket_id for alert in case.alerts)
        ]

    def case_of(self, incident_id: str) -> Case:
        cases = self.cases_of(incident_id)
        assert len(cases) == 1, f"expected one case for {incident_id}, found {[case.id for case in cases]}"
        return cases[0]

    def duplicate_ticket_ids(self) -> list[str]:
        seen: set[str] = set()
        duplicates: list[str] = []
        for case in self.cases.values():
            for alert in case.alerts:
                if alert.ticket_id in seen:
                    duplicates.append(alert.ticket_id)
                seen.add(alert.ticket_id)
        return duplicates

    def comment_texts(self, case: Case) -> list[str]:
        return [str(row["comment"]) for row in case.comments]

    # ------------------------------------------------------------------ what an analyst does in the UI

    def analyst_comment(self, case: Case, text: str, author: str = "Dana Levi") -> None:
        case.comments.append({
            "id": len(case.comments) + 1,
            "comment": text,
            "creator_full_name": author,
            "creator_user_id": "u-dana",
            "modification_time_unix_time_in_ms": self.now_ms,
        })
        self._touch(case)

    def analyst_set_priority(self, case: Case, priority: int) -> None:
        self._set_priority(case, priority, BY_PERSON)
        self._touch(case)

    def analyst_set_alert_priority(self, case: Case, alert: Alert, priority: int) -> None:
        """Google's recommended way to change a priority: on the alert. The case then takes its highest alert's."""
        alert.priority = int(priority)
        case.priority_log.append({"t": self.now_ms, "by": BY_PERSON, "reopened": False})
        self._inherit_priority(case)
        self._touch(case)

    def playbook_set_priority(self, case: Case, priority: int) -> None:
        """A playbook step or another script changes the priority: recorded as automation, like the job's own."""
        self._set_priority(case, priority, BY_AUTOMATION)
        self._touch(case)

    def analyst_assign(self, case: Case, user_name: str) -> None:
        case.assignee = user_name
        self._touch(case)

    def analyst_add_tag(self, case: Case, tag: str) -> None:
        # Seen on a real instance: a tag added or removed leaves the case's update time as it was.
        case.tags.append(tag)

    def analyst_remove_tag(self, case: Case, tag: str) -> None:
        case.tags = [name for name in case.tags if name.casefold() != tag.casefold()]

    def analyst_edit(self, case: Case, *, name: str | None = None, description: str | None = None) -> None:
        if name is not None:
            case.name = name
        if description is not None:
            case.description = description
        self._touch(case)

    def analyst_close(
        self, case: Case, reason: str = "Malicious", root_cause: str = "Phishing", comment: str = ""
    ) -> None:
        assert case.status == OPEN
        case.status = CLOSED
        case.closure = {"reason": reason, "rootCause": root_cause, "comment": comment}
        self._touch(case)

    def analyst_close_alert(
        self, case: Case, alert: Alert, reason: str = "NotMalicious", root_cause: str = "Other"
    ) -> Case:
        """Close one alert of a case. SecOps moves it to a new case and closes that case (Google's documentation)."""
        assert case.status == OPEN and alert in case.alerts and len(case.alerts) > 1
        self._next_case += 1
        moved = Case(
            id=self._next_case,
            name=alert.rule_generator,
            environment=case.environment,
            created_ms=self.now_ms,
            updated_ms=self.now_ms,
            priority=alert.priority,
            status=CLOSED,
            tags=list(case.tags),
            alerts=[alert],
            closure={"reason": reason, "rootCause": root_cause, "comment": ""},
        )
        case.alerts.remove(alert)
        alert.case_id = moved.id
        self.cases[moved.id] = moved
        self._touch(case)
        self._touch(moved)
        return moved

    def analyst_reopen(self, case: Case) -> None:
        assert case.status == CLOSED
        case.status = OPEN
        case.closure = {}
        # Seen on a real instance: a reopened case takes the priority of its highest alert, in the name of
        # whoever reopened it.
        self._inherit_priority(case, BY_PERSON, reopened=True)
        self._touch(case)

    def analyst_merge(self, surviving: Case, absorbed: Case) -> Case:
        return self._case(self._merge(surviving.id, absorbed.id))

    def _merge(self, surviving_id: int, absorbed_id: int) -> int:
        """Merge two cases and return the id of the case that holds the alerts afterwards."""
        surviving, absorbed = self._case(surviving_id), self._case(absorbed_id)
        if surviving.status != OPEN or absorbed.status != OPEN:
            raise SecOpsError("only open cases can be merged")
        sources = [absorbed]
        if self.merge_creates_new_case:
            self._next_case += 1
            merged = dataclasses.replace(
                surviving,
                id=self._next_case,
                created_ms=self.now_ms,
                alerts=[],
                comments=[],
                insights=[],
                tags=list(surviving.tags),
                closure={},
                priority_log=[],
            )
            self.cases[merged.id] = merged
            sources = [surviving, absorbed]
            surviving = merged
        for source in sources:
            for alert in source.alerts:
                alert.case_id = surviving.id
            surviving.alerts.extend(source.alerts)
            surviving.comments.extend(source.comments)
            surviving.insights.extend(source.insights)
            # Seen on a real instance: the wall records of the merged case move to the surviving case.
            surviving.priority_log.extend(dict(change) for change in source.priority_log)
            for tag in source.tags:
                if tag not in surviving.tags:
                    surviving.tags.append(tag)
            source.alerts, source.status, source.merged_into = [], MERGED, surviving.id
            self._touch(source)
        self._touch(surviving)
        return surviving.id

    # ------------------------------------------------------------------ TIPCommon functions the job calls

    def get_cases_by_timestamp_filter(
        self,
        chronicle_soar: Any,
        start_time: int,
        end_time: int,
        time_range_filter: int,
        environments: list[str],
        case_ids: list[int] | None = None,
    ) -> list[SingleJson]:
        self._call("list_cases")
        rows = [
            {"id": case.id, "updateTime": case.updated_ms, "tags": [{"displayName": tag} for tag in case.tags]}
            for case in self.cases.values()
            if case.updated_ms > start_time
            and case.environment in environments
            and case.status != MERGED
            and (not case_ids or case.id in case_ids)
        ]
        return sorted(rows, key=lambda row: row["updateTime"])

    def read_case(
        self,
        chronicle_soar: Any,
        case_id: Any,
        *,
        case_expand: list[str] | None = None,
        alert_expand: list[str] | None = None,
    ) -> CaseDetails:
        """A case with all its alerts, or with the first 50 on a platform where the list cannot be paged."""
        self._call("get_case")
        case = self._case(case_id)
        if case.status == MERGED and not self.merged_cases_readable:
            raise SecOpsError(f"404 Not Found: case {case_id}")
        return CaseDetails.from_json({
            "id": case.id,
            "createTime": case.created_ms,
            "updateTime": case.updated_ms,
            "displayName": case.name,
            "priority": case.priority,
            "assignee": case.assignee,
            "description": case.description,
            "environment": case.environment,
            "status": case.status,
            "tags": [{"displayName": tag} for tag in case.tags],
            "alertCount": len(case.alerts),
            "alerts": [
                {
                    "identifier": alert.identifier,
                    "displayName": alert.name,
                    "priority": alert.priority,
                    "ticketId": alert.ticket_id,
                    # Not the connector's source grouping identifier: SecOps keeps its own group id here.
                    "alertGroupIdentifier": f"{alert.name}_{alert.identifier}",
                    "ruleGenerator": alert.rule_generator,
                    "product": "Vega",
                    "vendor": "Vega",
                    "additionalProperties": json.dumps(alert.extensions),
                    "creationTimeUnixTimeInMs": alert.created_ms,
                    "modificationTimeUnixTimeInMs": 0,
                    "status": "Open",
                }
                for alert in (case.alerts if self.alerts_paged else case.alerts[:50])
            ],
        })

    def merged_sources(self, soar: Any, case_id: Any) -> set[str]:
        self._call("merged_sources")
        if not self.merges_recorded:
            return set()
        # A real instance moves the wall of a merged case to the surviving one, earlier merge records included.
        sources: set[str] = set()
        reached = {int(case_id)}
        while reached:
            reached = {
                case.id for case in self.cases.values() if case.merged_into in reached and str(case.id) not in sources
            }
            sources.update(str(item) for item in reached)
        return sources

    def set_case_description(self, soar: Any, case_id: int, description: str) -> None:
        self._call("set_description")
        case = self._open(case_id)
        if len(description) > 1000:
            raise SecOpsError("description is limited to 1000 characters")
        case.description = description
        self._touch(case)

    def set_case_title(self, soar: Any, case_id: int, title: str) -> None:
        self._call("set_title")
        case = self._open(case_id)
        if len(title) > 200:
            raise SecOpsError("title is limited to 200 characters")
        case.name = title
        self._touch(case)

    def _open(self, case_id: Any) -> Case:
        case = self._case(case_id)
        if case.status != OPEN:
            raise SecOpsError("400 errorCode 2000: the case is closed")
        return case

    def add_tags_to_case_in_bulk(self, chronicle_soar: Any, case_ids: list[int], tags: list[str]) -> SingleJson:
        self._call("add_tags")
        for case_id in case_ids:
            case = self._open(case_id)
            for tag in tags:
                if tag.casefold() not in {item.casefold() for item in case.tags}:
                    case.tags.append(tag)
            self._touch(case)
        return {}

    def remove_case_tag(self, chronicle_soar: Any, case_id: int, tag: str, alert_identifier: object = None) -> None:
        self._call("remove_tag")
        case = self._open(case_id)
        case.tags = [item for item in case.tags if item.casefold() != tag.casefold()]
        self._touch(case)

    def priority_changes(self, soar: Any, case_id: Any) -> list[SingleJson] | None:
        self._call("priority_changes")
        if not self.wall_readable:
            return None
        return sorted((dict(change) for change in self._case(case_id).priority_log), key=lambda change: change["t"])

    def alert_grouping_limit(self, soar: Any) -> int | None:
        self._call("alert_grouping_limit")
        return self.max_alerts_per_case if self.settings_api else None

    def grouping_rule_problem(self, soar: Any, product: str) -> str:
        try:
            self._call("grouping_rules")
        except SecOpsError:
            return "unverified"
        if not self.settings_api:
            return "unverified"
        return "missing" if not self.grouping_rule else "" if self.grouping_by_source_id else "other"

    def reopens_closed_cases(self, soar: Any) -> bool | None:
        self._call("reopen_setting")
        return self.reopen_closed_on_grouping if self.settings_api else None

    def added_entities(self, case: Case) -> list[tuple[str, str]]:
        """For assertions: the entities added to the case's alerts after ingestion."""
        return sorted((identifier, kind) for alert in case.alerts for identifier, kind, _properties in alert.entities)

    def ensure_grouping_rule(self, soar: Any, product: str, *, create: bool) -> str:
        self._call("grouping_rules")
        if not self.settings_api:
            return "unsupported"
        if self.grouping_rule:
            return "exists" if self.grouping_by_source_id else "other"
        if not create:
            return "missing"
        self._call("create_grouping_rule")
        self.grouping_rule = True
        return "created"

    def ensure_product_tag_rule(self, soar: Any, product: str, tag: str, *, create: bool) -> str:
        self._call("tag_rules")
        if not self.settings_api:
            return "unsupported"
        if self.tag_rule:
            return "exists"
        if not create:
            return "missing"
        self._call("create_tag_rule")
        self.tag_rule = True
        return "created"

    def context_of(self, context_type: int) -> dict[tuple[str, str], Any]:
        return self.global_context if int(context_type) == 0 else self.case_context

    def integration_instance_identifier(self, soar: Any, integration: str, environment: str) -> str:
        self._call("integration_instances")
        return self.integration_instances.get(environment, "")

    def custom_field_ids(self, soar: Any, names: list[str]) -> dict[str, int]:
        self._call("custom_fields")
        if self.custom_field_definitions is None:
            raise SecOpsError("404 Not Found: customFields")
        return {
            name: int(self.custom_field_definitions[name]["id"])
            for name in names
            if name in self.custom_field_definitions
        }

    def create_custom_field(self, soar: Any, name: str, kind: str, options: tuple[str, ...], description: str) -> int:
        self._call("create_custom_field")
        if self.custom_field_definitions is None or not self.settings_api:
            raise SecOpsError("custom fields cannot be created on this platform")
        field_id = len(self.custom_field_definitions) + 1
        self.custom_field_definitions[name] = {"id": field_id, "options": list(options)}
        return field_id

    def set_case_custom_fields(self, soar: Any, case_id: int, values: dict[int, str]) -> None:
        self._call("set_custom_fields")
        case = self._case(case_id)
        definitions = {int(item["id"]): item for item in (self.custom_field_definitions or {}).values()}
        for field_id, value in values.items():
            definition = definitions.get(int(field_id))
            if definition is None:
                raise SecOpsError(f"404 Not Found: custom field {field_id}")
            if definition["options"] and value not in definition["options"]:
                raise SecOpsError("For Type List, the selected value must be a valid option.")
        case.custom_fields.update({int(field_id): value for field_id, value in values.items()})
        self._touch(case)

    def custom_field(self, case: Case, name: str) -> str | None:
        """For assertions: the value of the named custom field on the case."""
        definition = (self.custom_field_definitions or {}).get(name)
        return case.custom_fields.get(int(definition["id"])) if definition else None

    def read_closing_comment(self, soar: Any, case_id: Any) -> str:
        return self._case(case_id).closure.get("comment", "")

    def list_secops_users(self, soar: Any) -> list[SingleJson]:
        self._call("list_users")
        return list(self.users)

    def read_case_comments(self, soar: Any, case_id: Any) -> list[SingleJson]:
        return soar.fetch_case_comments(case_id=case_id)

    def cases_merge_url(self, soar: Any) -> str | None:
        return "https://chronicle.test/v1beta/cases:merge" if self.merge_api_available else None

    def merge_cases(self, soar: Any, merge_url: str, destination_case_id: int, absorbed_case_id: int) -> int:
        self._call("merge_cases")
        together = len(self._case(destination_case_id).alerts) + len(self._case(absorbed_case_id).alerts)
        if self.merge_refuses_over_limit and together > self.max_alerts_per_case:
            raise RuntimeError("SecOps refused to merge the cases: ['the merged case would exceed the alert limit']")
        return self._merge(destination_case_id, absorbed_case_id)

    def reopen_case(self, soar: Any, case_id: int, comment: str) -> None:
        self._call("reopen_case")
        case = self._case(case_id)
        if case.status != CLOSED:
            raise SecOpsError("the case is not closed")
        case.status, case.closure = OPEN, {}
        self._inherit_priority(case, BY_AUTOMATION, reopened=True)
        self.analyst_comment(case, comment, author="Vega integration")


class SoarJob:
    """The SDK object a job script talks to."""

    TIMESTAMP_KEY = "timestamp"
    API_ROOT = "https://soar.test/api"

    def __init__(self, secops: SecOps, logger: Any) -> None:
        self._secops = secops
        self.LOGGER = logger
        self.script_name = "Vega - Sync Cases"
        self.unique_identifier = "job-1"
        self.vault_settings = None

    def get_configuration_from_server(self, integration_instance: str, provider: str) -> SingleJson:
        self._secops._call("integration_configuration")
        return dict(self._secops.integration_configuration.get(integration_instance) or {})

    def get_job_context_property(self, identifier: str, property_key: str) -> Any:
        return self._secops.job_context.get((identifier, property_key))

    def set_job_context_property(self, identifier: str, property_key: str, property_value: Any) -> None:
        if len(str(property_value)) > 3_000_000:
            raise SecOpsError("property value has reached maximum length")
        self._secops.job_context[(identifier, property_key)] = property_value

    def get_context_property(self, context_type: int, identifier: str, property_key: str) -> Any:
        return self._secops.context_of(context_type).get((identifier, property_key))

    def set_context_property(self, context_type: int, identifier: str, property_key: str, property_value: Any) -> None:
        self._secops.context_of(context_type)[(identifier, property_key)] = property_value

    def get_cases_by_ticket_id(self, ticket_id: str) -> list[int]:
        self._secops._call("cases_by_ticket")
        return [
            case.id
            for case in self._secops.cases.values()
            if case.status != MERGED and any(ticket_id in alert.ticket_id for alert in case.alerts)
        ]

    def fetch_case_comments(
        self, case_id: Any, time_filter_type: object = None, from_timestamp: object = None
    ) -> list[SingleJson]:
        self._secops._call("fetch_comments")
        return [dict(row) for row in self._secops._case(case_id).comments]

    def add_comment(self, comment: str, case_id: Any, alert_identifier: Any) -> None:
        self._secops._call("add_comment")
        self._secops.analyst_comment(self._secops._open(case_id), comment, author="Vega integration")

    def create_case_insight_internal(
        self,
        case_id: str,
        alert_identifier: str,
        triggered_by: str,
        title: str,
        content: str,
        entity_identifier: str,
        severity: int,
        insight_type: int,
        *args: object,
        **kwargs: object,
    ) -> bool:
        self._secops._call("create_insight")
        case = self._secops._open(case_id)
        case.insights.append({
            "title": title,
            "content": content,
            "triggered_by": triggered_by,
            "alert": alert_identifier,
            "severity": severity,
        })
        self._secops._touch(case)
        return True

    def change_case_priority(self, case_id: Any, alert_identifier: Any, priority: int) -> None:
        self._secops._call("change_priority")
        case = self._secops._open(case_id)
        self._secops._set_priority(case, int(priority), BY_AUTOMATION)
        self._secops._touch(case)

    def add_entity_to_case(
        self,
        case_id: str,
        alert_identifier: str,
        entity_identifier: str,
        entity_type: str,
        is_internal: bool,
        is_suspicous: bool,
        is_enriched: bool,
        is_vulnerable: bool,
        properties: SingleJson,
        environment: str,
    ) -> None:
        self._secops._call("add_entity")
        case = self._secops._open(case_id)
        alert = next((item for item in case.alerts if item.identifier == alert_identifier), None)
        if alert is None:
            raise SecOpsError(f"alert {alert_identifier} not found in case {case_id}")
        # Seen on a real instance: an entity the alert already has is stored once.
        if (entity_identifier, entity_type) not in {(row[0], row[1]) for row in alert.entities}:
            alert.entities.append((entity_identifier, entity_type, dict(properties or {})))
        self._secops._touch(case)

    def assign_case(self, user: str, case_id: Any, alert_identifier: Any) -> None:
        self._secops._call("assign_case")
        case = self._secops._open(case_id)
        if user.startswith("@"):
            # The SDK takes a role as well: "user/role (e.g. Admin, @Tier1)".
            case.assignee = user
            self._secops._touch(case)
            return
        match = next((row for row in self._secops.users if user in (row["displayName"], row["userName"])), None)
        if match is None:
            raise SecOpsError(f"user {user} not found")
        case.assignee = match["userName"]
        self._secops._touch(case)

    def close_case(self, root_cause: str, comment: str, reason: str, case_id: Any, alert_identifier: Any) -> None:
        self._secops._call("close_case")
        case = self._secops._open(case_id)
        if reason not in CLOSE_REASONS:
            raise SecOpsError(f"unknown close reason {reason}")
        case.status = CLOSED
        case.closure = {"reason": reason, "rootCause": root_cause, "comment": comment}
        self._secops._touch(case)

    def get_case_closure_details(self, case_ids: list[str]) -> list[SingleJson]:
        return [
            dict(self._secops._case(case_id).closure) for case_id in case_ids if self._secops._case(case_id).closure
        ]


class _AddressProvider:
    @staticmethod
    def provide_get_integration_configuration_address(identifier: str) -> str:
        return f"configuration/{identifier}"


class _ConfigurationSession:
    """Answers the one platform address a connector script reads with its session: an instance's settings."""

    def __init__(self, secops: SecOps) -> None:
        self._secops = secops

    def get(self, address: str, **_kwargs: Any) -> Any:
        self._secops._call("integration_configuration")
        identifier = address.rsplit("/", 1)[-1]
        found = self._secops.integration_configuration.get(identifier)
        status = 200 if found is not None else 404
        payload = dict(found or {})
        return type("Answer", (), {"status_code": status, "text": json.dumps(payload), "json": lambda self: payload})()


class ConnectorExecution:
    """The SDK object a connector script talks to."""

    def __init__(self, secops: SecOps, logger: Any, identifier: str = "connector-1") -> None:
        self._secops = secops
        self.LOGGER = logger
        self.script_name = ""
        self.context = type("Context", (), {})()
        self.context.connector_info = type("Info", (), {"identifier": identifier, "environment": secops.environment})()
        self.returned: list[Any] | None = None
        # The connector SDK has no method for an integration instance's settings: the integration asks the
        # platform address the SDK's get_configuration_from_server asks, over the script's session.
        self.address_provider = _AddressProvider()
        self.session = _ConfigurationSession(secops)

    @staticmethod
    def validate_siemplify_error(response: Any) -> None:
        if response.status_code >= 400:
            raise SecOpsError(f"{response.status_code}: {response.text}")

    def get_connector_context_property(self, identifier: str, property_key: str) -> Any:
        return self._secops.connector_context.get((identifier, property_key))

    def get_context_property(self, context_type: int, identifier: str, property_key: str) -> Any:
        return self._secops.context_of(context_type).get((identifier, property_key))

    def set_context_property(self, context_type: int, identifier: str, property_key: str, property_value: Any) -> None:
        self._secops.context_of(context_type)[(identifier, property_key)] = property_value

    def set_connector_context_property(self, identifier: str, property_key: str, property_value: Any) -> None:
        if len(str(property_value)) > 3_000_000:
            raise SecOpsError("property value has reached maximum length")
        self._secops.connector_context[(identifier, property_key)] = property_value

    def return_package(self, alerts: list[Any]) -> None:
        self.returned = list(alerts)
