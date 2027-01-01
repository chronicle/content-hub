"""The SecOps features the integration relies on beyond cases and alerts, against answers of the shape a real
instance gave on 10 December 2026: who changed a priority (case wall), the alerts-per-case limit, the grouping
and tag rules, custom fields. And what an action means when it runs on a whole case."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest
import requests

from vega.core import case_context, secops_cases
from vega.core.case_content import case_priority, incident_case_title, verdict_state
from vega.core.constants import CASE_SYNC_STATE_CONTEXT_KEY
from vega.core.status_sync import closure_verdict
from vega.tests.sim.platform import OnePlatformSoarApi, use_client

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

INSTANCE = "projects/p/locations/us/instances/i"


class _Response:
    def __init__(self, body: SingleJson, status: int = 200) -> None:
        self._body, self.status_code, self.text = body, status, json.dumps(body)

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} Error", response=self)

    def json(self) -> SingleJson:
        return self._body


class _Api(OnePlatformSoarApi):
    """The unified platform's client with canned answers per method and path."""

    def __init__(self, answers: dict[object, object]) -> None:
        self.requests, self._answers, self.params = [], answers, SimpleNamespace()

    def _make_request(
        self,
        method: object,
        endpoint: str,
        params: SingleJson | None = None,
        json_payload: SingleJson | None = None,
        headers: object = None,
    ) -> _Response:
        self.requests.append((method.value, endpoint, json_payload))
        answer = self._answers.get((method.value, endpoint), _Response({"error": {"code": 404}}, 404))
        return answer(json_payload) if callable(answer) else answer


def _platform(monkeypatch: pytest.MonkeyPatch, answers: dict[object, object]) -> _Api:
    api = _Api(answers)
    use_client(monkeypatch, api)
    return api


def _soar_only(monkeypatch: pytest.MonkeyPatch) -> None:
    use_client(monkeypatch, object())


def _record(
    kind: int | str,
    author: str,
    at: int | str,
    data: SingleJson | None = None,
    alert: str | None = None,
    name: str | None = None,
) -> SingleJson:
    record = {
        "name": f"{INSTANCE}/cases/1023/caseWallRecords/{name or 'CaseUpdatedActions1'}",
        "caseId": "1023",
        "activityType": "CASE_STATUS_CHANGE",
        "activityKind": kind,
        "createTime": str(at),
        "activityDataJson": json.dumps(data if data is not None else {}),
    }
    if author is not None:
        record["creatorUserId"] = author
    if alert:
        record["alertIdentifier"] = alert
    return record


def _priority(
    author: str, at: int | str, text: str = "Case priority changed from High to Critical", alert: str | None = None
) -> SingleJson:
    return _record("PRIORITY_CHANGED", author, at, {"kind": 11, "comment": text, "newValueJson": "100"}, alert)


# ------------------------------------------------------------------ what the analyst wrote on a close


_CLOSE_ENDING = " \nAll attached playbooks and playbook blocks have been terminated.\nAll Alerts were closed."
_TWO_PARAGRAPHS = "The sign-in is the user's own travel.\n\nConfirmed with the manager:\n- same laptop\n- same phone"


@pytest.mark.parametrize(
    ("recorded", "read"),
    [
        ("Approved scan." + _CLOSE_ENDING, "Approved scan."),
        (_TWO_PARAGRAPHS + _CLOSE_ENDING, _TWO_PARAGRAPHS),
        (_CLOSE_ENDING, ""),
        ("", ""),
        (" \nA line a later SecOps version adds by itself.", ""),
        ("Approved scan.", "Approved scan."),
    ],
)
def test_a_closing_comment_is_read_whole_and_without_what_secops_adds(
    monkeypatch: pytest.MonkeyPatch, recorded: str, read: str
) -> None:
    closed = _record("CASE_CLOSED", "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", 1000, {"kind": 9, "comment": recorded})
    api = _platform(monkeypatch, {("GET", "/cases/1023/caseWallRecords"): _Response({"caseWallRecords": [closed]})})
    monkeypatch.setattr(secops_cases, "get_soar_client", lambda soar: api)
    assert secops_cases.read_closing_comment(object(), 1023) == read

    legacy = {
        "activityKind": 9,
        "description": f"Case closed root cause: Other\nReason: Not Malicious\nComment: {recorded}",
    }
    soar_only = SimpleNamespace(get_case_close_comment=lambda case_id: _Response({"objectsList": [{}, legacy]}))
    monkeypatch.setattr(secops_cases, "get_soar_client", lambda soar: soar_only)
    assert secops_cases.read_closing_comment(object(), 1023) == read


def test_a_close_record_that_cannot_be_read_is_an_error_and_a_missing_one_is_no_comment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    api = _platform(monkeypatch, {("GET", "/cases/1023/caseWallRecords"): _Response({"error": {"code": 503}}, 503)})
    monkeypatch.setattr(secops_cases, "get_soar_client", lambda soar: api)
    with pytest.raises(Exception):
        secops_cases.read_closing_comment(object(), 1023)
    for answer in ({"caseWallRecords": []}, {}, {"objectsList": []}):
        empty = SimpleNamespace(get_case_close_comment=lambda case_id, answer=answer: _Response(answer))
        monkeypatch.setattr(secops_cases, "get_soar_client", lambda soar, empty=empty: empty)
        assert secops_cases.read_closing_comment(object(), 1023) == ""


# ---------------------------------------------------------------------- who changed a priority


def test_the_wall_names_secops_itself_any_automation_and_a_person(monkeypatch: pytest.MonkeyPatch) -> None:
    wall = [
        _record("CASE_STAGE_CHANGED", "System", 1000, {"stage": "Triage"}),
        _priority("Siemplify automation", 2000),
        _priority("System", 3000, "Case priority changed from Critical to Low", alert="ALRT-1 - X_VEGA:INCIDENT:1"),
        _priority("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", 4000),
        _record("COMMENT", "Automation", 5000, {"comment": "Case priority changed from Low to High"}),
    ]
    _platform(monkeypatch, {("GET", "/cases/1023/caseWallRecords"): _Response({"caseWallRecords": wall})})
    changes = secops_cases.priority_changes(object(), 1023)
    assert [(change["t"], change["by"], change["reopened"]) for change in changes] == [
        (2000, "automation", False),
        (3000, "system", False),
        (4000, "person", False),
    ]


def test_the_priority_a_reopened_case_gets_is_not_a_decision_whoever_reopened_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Seen on the real instance: CASE_REOPENED, then 0.4 s later PRIORITY_CHANGED in the reopener's name."""
    wall = [
        _record(
            "CASE_REOPENED", "Siemplify automation", 1796858278879, {"comment": "reopened"}, name="CaseReopenedActions2"
        ),
        _priority("Siemplify automation", 1796858279296, "Case priority changed from Medium to High"),
        _priority("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", 1796858999000),
    ]
    _platform(monkeypatch, {("GET", "/cases/1023/caseWallRecords"): _Response({"caseWallRecords": wall})})
    first, second = secops_cases.priority_changes(object(), 1023)
    assert (first["by"], first["reopened"]) == ("automation", True)
    assert (second["by"], second["reopened"]) == ("person", False)


def test_a_record_time_may_be_iso_text_and_one_that_cannot_be_read_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    iso = _priority("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "2026-12-10T23:00:00.500Z")
    _platform(monkeypatch, {("GET", "/cases/1023/caseWallRecords"): _Response({"caseWallRecords": [iso]})})
    (change,) = secops_cases.priority_changes(object(), 1023)
    assert change["t"] == 1796943600500
    broken = _priority("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "yesterday")
    _platform(monkeypatch, {("GET", "/cases/1023/caseWallRecords"): _Response({"caseWallRecords": [broken]})})
    with pytest.raises(ValueError):
        secops_cases.priority_changes(object(), 1023)


def test_inside_the_platform_the_kinds_are_numbers_and_the_reopening_is_known_by_its_record_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reopened = _record(7, "Siemplify automation", 1000, {"comment": "reopened"}, name="CaseReopenedActions9")
    change = _record(3, "System", 1300, {"kind": 11, "comment": "Case priority changed", "newValueJson": "80"})
    _platform(monkeypatch, {("GET", "/cases/1023/caseWallRecords"): _Response({"caseWallRecords": [reopened, change]})})
    (found,) = secops_cases.priority_changes(object(), 1023)
    assert (found["by"], found["reopened"]) == ("system", True)


def test_a_wall_that_cannot_be_read_is_an_error_and_a_soar_only_platform_says_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _platform(monkeypatch, {("GET", "/cases/1023/caseWallRecords"): _Response({"error": {"code": 503}}, 503)})
    with pytest.raises(Exception):
        secops_cases.priority_changes(object(), 1023)
    _soar_only(monkeypatch)
    assert secops_cases.priority_changes(object(), 1023) is None


# ---------------------------------------------------------------------- settings


def test_the_alerts_per_case_limit_is_read_from_the_alert_grouping_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    path = "/moduleSettings/AlertGroupingSettings/properties/MaxAGroupingForAlerts"
    answer = {"name": f"{INSTANCE}{path}", "value": "90", "type": "INT", "displayName": "MaxAGroupingForAlerts"}
    _platform(monkeypatch, {("GET", path): _Response(answer)})
    assert secops_cases.alert_grouping_limit(object()) == 90
    _platform(monkeypatch, {("GET", path): _Response({"error": {"code": 403}}, 403)})
    assert secops_cases.alert_grouping_limit(object()) is None
    _soar_only(monkeypatch)
    assert secops_cases.alert_grouping_limit(object()) is None


GROUPING_RULES = [
    {
        "name": f"{INSTANCE}/alertGroupingRules/2",
        "category": "PRODUCT_NAME",
        "groupingType": "SOURCE_GROUPING_IDENTIFIER",
        "categoryDetails": [{"identifier": "Wiz_Defend", "displayName": "Wiz_Defend"}],
    },
    {
        "name": f"{INSTANCE}/alertGroupingRules/1",
        "category": "ALL",
        "groupingType": "ENTITIES",
        "categoryDetails": [{"identifier": "All alerts", "displayName": "All alerts"}],
    },
]


def test_the_grouping_rule_for_product_vega_is_created_only_when_there_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    created = []
    api = _platform(
        monkeypatch,
        {
            ("GET", "/alertGroupingRules"): _Response({"alertGroupingRules": list(GROUPING_RULES)}),
            ("POST", "/alertGroupingRules"): lambda body: (
                created.append(body) or _Response({"name": f"{INSTANCE}/alertGroupingRules/5", **body})
            ),
        },
    )
    assert secops_cases.ensure_grouping_rule(object(), "Vega", create=False) == "missing" and not created
    assert secops_cases.ensure_grouping_rule(object(), "Vega", create=True) == "created"
    assert created == [
        {
            "category": "PRODUCT_NAME",
            "groupingType": "SOURCE_GROUPING_IDENTIFIER",
            "categoryDetails": [{"identifier": "Vega", "displayName": "Vega"}],
            "entityType": [],
        }
    ]
    vega_rule = {
        "name": f"{INSTANCE}/alertGroupingRules/4",
        "category": "PRODUCT_NAME",
        "groupingType": "SOURCE_GROUPING_IDENTIFIER",
        "categoryDetails": [{"identifier": "Vega", "displayName": "Vega"}],
    }
    _platform(
        monkeypatch, {("GET", "/alertGroupingRules"): _Response({"alertGroupingRules": [vega_rule, *GROUPING_RULES]})}
    )
    assert secops_cases.ensure_grouping_rule(object(), "Vega", create=True) == "exists"
    assert [request for request in api.requests if request[0] == "POST"] == [
        ("POST", "/alertGroupingRules", created[0])
    ]


def test_a_rule_an_administrator_set_to_group_vega_another_way_is_left_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    by_entities = {"category": "PRODUCT_NAME", "groupingType": "ENTITIES", "categoryDetails": [{"identifier": "Vega"}]}
    api = _platform(monkeypatch, {("GET", "/alertGroupingRules"): _Response({"alertGroupingRules": [by_entities]})})
    assert secops_cases.ensure_grouping_rule(object(), "Vega", create=True) == "other"
    assert all(method == "GET" for method, _path, _body in api.requests)


def test_the_tag_rule_for_product_vega_is_created_only_when_there_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    created = []
    answers = {
        ("GET", "/caseTagDefinitions"): _Response({
            "caseTagDefinitions": [
                {"displayName": "Overflow", "matchCriteria": "SYSTEM"},
                {"displayName": "Vega Verdict: Benign", "matchCriteria": "DATA_DRIVEN", "comparisonType": "EXACT"},
            ]
        }),
        ("POST", "/caseTagDefinitions"): lambda body: created.append(body) or _Response({"name": "x/28", **body}),
    }
    _platform(monkeypatch, answers)
    assert secops_cases.ensure_product_tag_rule(object(), "Vega", "Vega", create=False) == "missing"
    assert secops_cases.ensure_product_tag_rule(object(), "Vega", "Vega", create=True) == "created"
    assert created == [
        {
            "displayName": "Vega",
            "matchCriteria": "BY_PRODUCT",
            "value": "Vega",
            "comparisonType": "EXACT",
            "priority": 1,
            "canBeCaseTitle": False,
        }
    ]
    answers[("GET", "/caseTagDefinitions")] = _Response({"caseTagDefinitions": [created[0]]})
    assert secops_cases.ensure_product_tag_rule(object(), "Vega", "Vega", create=True) == "exists"
    _soar_only(monkeypatch)
    assert secops_cases.ensure_product_tag_rule(object(), "Vega", "Vega", create=True) == "unsupported"
    assert secops_cases.ensure_grouping_rule(object(), "Vega", create=True) == "unsupported"


# ---------------------------------------------------------------------- custom fields


class _Session:
    def __init__(self, answers: dict[object, object]) -> None:
        self.requests, self._answers = [], answers

    def request(
        self,
        method: str,
        url: str,
        params: SingleJson | None = None,
        json: SingleJson | None = None,
        timeout: tuple[int, int] | None = None,
    ) -> _Response:
        assert timeout, "a request to SecOps without a time limit can hold the job"
        self.requests.append((method, url, json))
        return self._answers[(method, url.rsplit("/v1alpha", 1)[1])]


FIELDS = {
    "customFields": [
        {
            "name": f"{INSTANCE}/customFields/2",
            "displayName": "Vega Incident ID",
            "type": "FREE_TEXT",
            "scopes": "Case",
            "id": "2",
        },
        {
            "name": f"{INSTANCE}/customFields/1",
            "displayName": "Vega Verdict",
            "type": "LIST",
            "scopes": "Case",
            "id": "1",
        },
        {
            "name": f"{INSTANCE}/customFields/3",
            "displayName": "Vega Severity",
            "type": "LIST",
            "scopes": "Alert",
            "id": "3",
        },
        {
            "name": f"{INSTANCE}/customFields/4",
            "displayName": "Customer field",
            "type": "FREE_TEXT",
            "scopes": "Case",
            "id": "4",
        },
    ],
    "totalSize": 4,
}


def _soar(monkeypatch: pytest.MonkeyPatch, answers: dict[object, object]) -> SimpleNamespace:
    monkeypatch.setattr(secops_cases, "get_sdk_api_uri", lambda soar: "https://chronicle.test/v1alpha")
    return SimpleNamespace(session=_Session(answers))


def test_case_custom_fields_are_found_by_name_and_only_with_case_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    soar = _soar(monkeypatch, {("GET", "/customFields"): _Response(FIELDS)})
    monkeypatch.setattr(secops_cases, "is_unified_platform", lambda: True)
    names = ["Vega Incident ID", "Vega Verdict", "Vega Severity"]
    assert secops_cases.custom_field_ids(soar, names) == {"Vega Incident ID": 2, "Vega Verdict": 1}
    soar = _soar(monkeypatch, {("GET", "/customFields"): _Response({})})
    assert secops_cases.custom_field_ids(soar, names) == {}
    soar = _soar(monkeypatch, {("GET", "/customFields"): _Response({"error": {"code": 404}}, 404)})
    with pytest.raises(Exception):
        secops_cases.custom_field_ids(soar, names)


def test_a_custom_field_is_created_with_case_scope_and_its_options(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = []
    _platform(
        monkeypatch, {("POST", "/customFields"): lambda body: sent.append(body) or _Response({"id": "7", **body})}
    )
    assert (
        secops_cases.create_custom_field(object(), "Vega Verdict", "LIST", ("Malicious", "Benign"), "The verdict.") == 7
    )
    assert sent == [
        {
            "displayName": "Vega Verdict",
            "type": "LIST",
            "scopes": "Case",
            "description": "The verdict.",
            "multipleOptions": {"values": ["Malicious", "Benign"]},
        }
    ]
    _soar_only(monkeypatch)
    with pytest.raises(NotImplementedError):
        secops_cases.create_custom_field(object(), "Vega Verdict", "LIST", ("Malicious",), "The verdict.")


def test_the_values_of_one_case_are_written_in_one_request(monkeypatch: pytest.MonkeyPatch) -> None:
    answer = {"customFieldValues": [{"customFieldId": "1", "scope": "CASE", "values": ["Malicious"]}]}
    soar = _soar(monkeypatch, {("POST", "/cases/1062/customFieldValues:batchUpdate"): _Response(answer)})
    secops_cases.set_case_custom_fields(soar, 1062, {1: "Malicious", 2: "INC-EF56G"})
    ((_method, _url, body),) = soar.session.requests
    assert body == {
        "requests": [
            {"customFieldId": 1, "values": ["Malicious"], "identifier": 1062},
            {"customFieldId": 2, "values": ["INC-EF56G"], "identifier": 1062},
        ]
    }
    refused = {"error": {"code": 400, "message": "For Type List, the selected value must be a valid option."}}
    soar = _soar(monkeypatch, {("POST", "/cases/1062/customFieldValues:batchUpdate"): _Response(refused, 400)})
    with pytest.raises(Exception):
        secops_cases.set_case_custom_fields(soar, 1062, {1: "Bogus"})


# ---------------------------------------------------------------------- title, verdict and priority


@pytest.mark.parametrize(
    ("incident", "state", "title"),
    [
        (
            {"name": "Account takeover", "verdict": "MALICIOUS", "investigationStatus": "COMPLETED"},
            "Malicious",
            "[Malicious] Account takeover",
        ),
        (
            {"name": "Account takeover", "verdict": "NA", "investigationStatus": "INVESTIGATING"},
            "Investigating",
            "[Investigating] Account takeover",
        ),
        (
            {"name": "Account takeover", "verdict": None, "investigationStatus": "NEW"},
            "Investigating",
            "[Investigating] Account takeover",
        ),
        (
            {"name": "Account takeover", "verdict": "NA", "investigationStatus": "FAILED"},
            "No verdict",
            "[No verdict] Account takeover",
        ),
        (
            {"name": "Account takeover", "verdict": "inconclusive", "investigationStatus": "COMPLETED"},
            "Inconclusive",
            "[Inconclusive] Account takeover",
        ),
    ],
)
def test_the_title_starts_with_the_verdict_or_with_what_stands_in_its_place(
    incident: SingleJson, state: str, title: str
) -> None:
    assert verdict_state(incident) == state
    assert incident_case_title({**incident, "vegaUniqueIncidentId": "INC-AB12C"}) == title


def test_a_severity_or_verdict_vega_does_not_define_gives_a_medium_priority_and_never_an_error() -> None:
    assert case_priority({"verdict": "MALICIOUS", "severity": "URGENT"}) == 80
    assert case_priority({"verdict": "SOMETHING NEW", "severity": "HIGH"}) == 80
    assert case_priority({"verdict": "SOMETHING NEW", "severity": None}) == 60
    assert case_priority({}) == 60


def test_closing_a_case_as_maintenance_says_nothing_about_the_verdict() -> None:
    assert closure_verdict(reason="Maintenance", current="SUSPICIOUS") is None
    assert closure_verdict(reason="MAINTENANCE", comment="patch window", current="SUSPICIOUS") is None
    assert closure_verdict(reason="NotMalicious", current="SUSPICIOUS").value == "BENIGN"
    assert closure_verdict(reason="Malicious", current="BENIGN").value == "MALICIOUS"
    assert closure_verdict(reason="Inconclusive", current="MALICIOUS").value == "INCONCLUSIVE"


# ---------------------------------------------------------------------- an action on an alert, and on a whole case


def _alert(incident_id: str, signal_id: str) -> SimpleNamespace:
    return SimpleNamespace(
        ticket_id=f"Vega:incident:{incident_id}:signal:{signal_id}",
        external_id=None,
        identifier=f"a-{signal_id}",
        device_vendor="Vega",
        device_product="Vega",
        additional_properties="{}",
        alert_group_identifier="g",
        security_events=[],
    )


class _Action:
    """What the SDK gives an action: the case, and the current alert unless the action runs on the whole case."""

    def __init__(
        self,
        alerts: list[SimpleNamespace],
        current: SimpleNamespace | None = None,
        state: str | None = None,
        raises: bool = False,
    ) -> None:
        self.case = SimpleNamespace(alerts=alerts)
        self._current, self._state, self._raises = current, state, raises
        self.LOGGER = SimpleNamespace(warn=lambda *args, **kwargs: None)

    @property
    def current_alert(self) -> SimpleNamespace | None:
        if self._raises:
            raise RuntimeError("no current alert in a case playbook")
        return self._current

    def get_case_context_property(self, key: str) -> str | None:
        assert key == CASE_SYNC_STATE_CONTEXT_KEY
        return self._state


def test_on_an_alert_an_action_means_that_alerts_incident_and_signal() -> None:
    alerts = [_alert("inc-a", "sig-1"), _alert("inc-b", "sig-2")]
    action = _Action(alerts, current=alerts[1], state=json.dumps({"incident": "inc-a"}))
    assert case_context.current_incident_id(action) == "inc-b"
    assert case_context.current_signal_ids(action) == ["sig-2"]


@pytest.mark.parametrize("raises", [False, True], ids=["current alert is None", "the SDK raises"])
def test_on_a_whole_case_an_action_means_the_incident_the_job_follows_and_no_single_signal(raises: bool) -> None:
    alerts = [_alert("inc-b", "sig-1"), _alert("inc-b", "sig-2"), _alert("inc-a", "sig-3")]
    action = _Action(alerts, state=json.dumps({"incident": "inc-a"}), raises=raises)
    assert case_context.current_incident_id(action) == "inc-a"
    assert case_context.current_signal_ids(action) == []


def test_on_a_case_the_job_has_not_synced_yet_it_is_the_incident_with_the_most_alerts() -> None:
    alerts = [_alert("inc-a", "sig-1"), _alert("inc-b", "sig-2"), _alert("inc-b", "sig-3")]
    assert case_context.current_incident_id(_Action(alerts, state=None)) == "inc-b"
    assert case_context.current_incident_id(_Action([], state="not json")) == ""
