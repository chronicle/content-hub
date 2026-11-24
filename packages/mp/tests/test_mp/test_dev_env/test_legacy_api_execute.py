# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Contract tests for the Legacy SOAR `BackendAPI` execute, case, and instance methods.

Response bodies mirror the Legacy camelCase JSON: PascalCase enum member names,
integer action statuses, `<snake>`/`items`/`<camel>` list envelopes, and HTTP 204
for empty lists.
"""

from __future__ import annotations

import json
from http import HTTPStatus
from typing import TYPE_CHECKING, Any

import pytest

from mp.dev_env import models
from mp.dev_env.api import BackendAPI
from mp.dev_env.errors import ActionNotFoundError, ApiRequestError, CaseNotFoundError, StagingNotFoundError
from mp.dev_env.models import (
    ActionPayload,
    IdeActionTestRequest,
    LiveCaseActionRequest,
    RemoteActionParamDef,
)

from .http_fakes import FakeResponse, FakeSession

if TYPE_CHECKING:
    from mp.dev_env.models import ActionExecutionResult

ROOT: str = "https://soar.test"
ONE_P: str = f"{ROOT}/api/1p/external/v1"
STAGING_ID: str = "VirusTotal__3f2b1c4e-8d7a-4e21-9b0f-1a2b3c4d5e6f"
INSTANCE_ID: str = "9c1e2d3f-aaaa-bbbb-cccc-0123456789ab"
IDE_CARDS_URL: str = f"{ROOT}/api/external/v1/ide/GetIdeItemCards?format=camel"
IDE_CARDS: list[dict[str, Any]] = [
    {
        "identifier": STAGING_ID,
        "isCustomIntegration": False,
        "productionIntegrationIdentifier": "VirusTotal",
        "cards": [{"id": 4711, "type": 1, "name": "Scan IP", "integration": STAGING_ID}],
    },
    {"identifier": "VirusTotal", "isCustomIntegration": False, "productionIntegrationIdentifier": None, "cards": []},
]


def _api(session: FakeSession) -> BackendAPI:
    api: BackendAPI = BackendAPI(api_root=ROOT, api_key="test_key")
    api.session = session  # ty: ignore[invalid-assignment]
    return api


def _envelope(snake: str, camel: str, items: list[dict[str, Any]]) -> dict[str, Any]:
    body: dict[str, Any] = {snake: items, "items": items, "totalSize": len(items)}
    body[camel] = items
    return body


def _session_with_cards() -> FakeSession:
    session: FakeSession = FakeSession()
    session.add("GET", IDE_CARDS_URL, FakeResponse(IDE_CARDS))
    return session


def _action(
    *parameters: RemoteActionParamDef,
    values: dict[str, str] | None = None,
    is_async: bool = False,
    timeout_seconds: int = 180,
) -> ActionPayload:
    return ActionPayload(
        display_name="Scan IP",
        script="print('hi')",
        parameters=parameters,
        parameter_values=values or {},
        is_async=is_async,
        timeout_seconds=timeout_seconds,
    )


def test_legacy_get_installed_and_resolve_staging_identifier_via_ide_cards() -> None:
    session: FakeSession = _session_with_cards()
    session.add(
        "GET",
        f"{ONE_P}/integrations",
        FakeResponse({
            "integrations": [
                {"identifier": "VirusTotal", "displayName": "VirusTotal"},
                {
                    "identifier": STAGING_ID,
                    "displayName": "VirusTotal",
                    "staging": True,
                    "productionIdentifier": "VirusTotal",
                },
            ],
            "items": [],
            "totalSize": 2,
        }),
    )
    api: BackendAPI = _api(session)

    installed = api.get_installed_integrations()
    assert [(i.identifier, i.is_staging, i.production_identifier) for i in installed] == [
        ("VirusTotal", False, None),
        (STAGING_ID, True, "VirusTotal"),
    ]
    (list_call,) = session.calls_to("GET", f"{ONE_P}/integrations")
    assert list_call.timeout == models.LOOKUP_TIMEOUT

    assert api.resolve_staging_identifier("VirusTotal") == STAGING_ID
    (cards_call,) = session.calls_to("GET", IDE_CARDS_URL)
    assert cards_call.timeout == models.LOOKUP_TIMEOUT
    with pytest.raises(StagingNotFoundError, match="Shodan"):
        api.resolve_staging_identifier("Shodan")

    # The pre-existing helpers used by `mp push view` keep their names, URLs, and call shape.
    listed_route: FakeResponse | Exception = session.routes["GET", f"{ONE_P}/integrations"][0]
    assert isinstance(listed_route, FakeResponse)
    assert api.list_installed_integrations() == listed_route.body["integrations"]
    session.add(
        "GET", f"{ONE_P}/integrations/$all/integrationInstances", FakeResponse(status_code=HTTPStatus.NO_CONTENT)
    )
    assert api.list_integration_instances() == []
    legacy_call = session.calls_to("GET", f"{ONE_P}/integrations/$all/integrationInstances")[0]
    assert legacy_call.timeout is None


def test_legacy_get_integration_instances_and_deployed_action() -> None:
    session: FakeSession = _session_with_cards()
    instance: dict[str, Any] = {
        "identifier": INSTANCE_ID,
        "displayName": "VirusTotal - Default Staging Instance",
        "environment": "*",
        "configured": True,
    }
    session.add(
        "GET",
        f"{ONE_P}/integrations/{STAGING_ID}/integrationInstances",
        FakeResponse(_envelope("integration_instances", "integrationInstances", [instance])),
    )
    session.add(
        "GET",
        f"{ONE_P}/integrations/VirusTotal/integrationInstances",
        FakeResponse(status_code=HTTPStatus.NO_CONTENT),
    )
    session.add(
        "GET",
        f"{ONE_P}/integrations/{STAGING_ID}/actions",
        FakeResponse({"actions": [{"id": 4711, "displayName": "Scan IP"}], "items": [], "totalSize": 1}),
    )
    session.add(
        "GET",
        f"{ONE_P}/integrations/{STAGING_ID}/actions/4711",
        FakeResponse({
            "id": 4711,
            "displayName": "Scan IP",
            "script": "script body",
            "scriptResultName": "is_success",
            "timeoutSeconds": 300,
            "async": False,
            "parameters": [
                {"displayName": "Mode", "type": "List", "optionalValues": ["a", "b"], "mandatory": True},
                {"displayName": "Playbook", "type": "WFS_Repository", "defaultValue": "x"},
                {"displayName": "Reason", "type": "CloseCase_Reason_Repository"},
                {"displayName": "Choice", "type": "MultipleChoiceParameter"},
                {"displayName": "Span", "type": "TimeSpanSeconds"},
                {"displayName": "Numeric", "type": 1},
            ],
        }),
    )
    session.add("GET", f"{ONE_P}/integrations/{STAGING_ID}/actions/1", FakeResponse(status_code=HTTPStatus.NO_CONTENT))
    session.add("GET", f"{ONE_P}/integrations/{STAGING_ID}/actions/2", FakeResponse({}, HTTPStatus.NOT_FOUND))
    api: BackendAPI = _api(session)

    instances = api.get_integration_instances("VirusTotal", is_staging=True)
    assert [(i.identifier, i.display_name, i.configured, i.environment) for i in instances] == [
        (INSTANCE_ID, "VirusTotal - Default Staging Instance", True, "*")
    ]
    assert api.get_integration_instances("VirusTotal", is_staging=False) == []

    summaries = api.list_deployed_actions("VirusTotal", is_staging=True)
    assert [(s.identifier, s.display_name) for s in summaries] == [("4711", "Scan IP")]

    payload: ActionPayload = api.get_deployed_action("VirusTotal", "4711", is_staging=True)
    assert (payload.display_name, payload.script, payload.timeout_seconds) == ("Scan IP", "script body", 300)
    assert [(p.name, p.param_type) for p in payload.parameters] == [
        ("Mode", "DDL"),
        ("Playbook", "PLAYBOOK_NAME"),
        ("Reason", "CLOSE_CASE_REASONS"),
        ("Choice", "MULTI_CHOICE_PARAMETER"),
        ("Span", "TIME_SPAN_SECONDS"),
        ("Numeric", "BOOLEAN"),
    ]
    assert payload.parameters[0].optional_values == ("a", "b")
    assert payload.parameters[0].mandatory is True
    assert payload.parameters[1].default_value == "x"

    with pytest.raises(ActionNotFoundError):
        api.get_deployed_action("VirusTotal", "1", is_staging=True)
    with pytest.raises(ActionNotFoundError):
        api.get_deployed_action("VirusTotal", "2", is_staging=True)

    lookups = [c for c in session.calls if c.url.startswith(ONE_P)]
    assert all(c.timeout == models.LOOKUP_TIMEOUT for c in lookups)
    assert len(session.calls_to("GET", IDE_CARDS_URL)) == 1


def test_legacy_list_and_get_case_normalizes_pascal_case_enums_and_204_empty() -> None:
    session: FakeSession = FakeSession()
    cases: list[dict[str, Any]] = [
        {
            "id": 7,
            "displayName": "Test",
            "type": "Test",
            "status": "Opened",
            "environment": "Env",
            "priority": "PriorityMedium",
        },
        {"id": 8, "displayName": "Ext", "type": "External", "status": "Opened", "environment": "Env"},
        {"id": 9, "displayName": "Req", "type": "Request", "status": "Opened", "environment": "Env"},
    ]
    session.add(
        "GET",
        f"{ONE_P}/cases",
        FakeResponse({"cases": cases, "items": cases, "totalSize": 3, "nextPageToken": "more"}),
        FakeResponse(status_code=HTTPStatus.NO_CONTENT),
    )
    session.add(
        "GET",
        f"{ONE_P}/cases/7",
        FakeResponse({"id": 7, "displayName": "Test", "type": "Test", "status": "Closed", "environment": "Env"}),
    )
    alerts: list[dict[str, Any]] = [
        {"id": 1, "alertGroupIdentifier": "g1", "identifier": "a1", "status": "Open", "playbookStatus": 0},
        {"id": 2, "alertGroupIdentifier": "g2", "identifier": "a2", "status": "Close"},
    ]
    session.add("GET", f"{ONE_P}/cases/7/caseAlerts", FakeResponse(_envelope("case_alerts", "caseAlerts", alerts)))
    session.add("GET", f"{ONE_P}/cases/8", FakeResponse({"id": 8, "type": "External", "status": "Opened"}))
    session.add("GET", f"{ONE_P}/cases/8/caseAlerts", FakeResponse(status_code=HTTPStatus.NO_CONTENT))
    session.add("GET", f"{ONE_P}/cases/404", FakeResponse({}, HTTPStatus.NOT_FOUND))
    session.add("GET", f"{ONE_P}/cases/204", FakeResponse(status_code=HTTPStatus.NO_CONTENT))
    api: BackendAPI = _api(session)

    listed = api.list_cases(include_real_cases=True, limit=2)
    assert [(c.case_id, c.case_type, c.status, c.priority) for c in listed] == [
        (7, "TEST", "OPENED", "PRIORITY_MEDIUM"),
        (8, "EXTERNAL", "OPENED", ""),
    ]
    assert api.list_cases(include_real_cases=False) == []
    first, second = session.calls_to("GET", f"{ONE_P}/cases")
    assert first.params == {"filter": "status='OPENED'", "orderBy": "createTime desc", "pageSize": 2}
    assert second.params == {"filter": "type='TEST' and status='OPENED'", "orderBy": "createTime desc", "pageSize": 20}

    assert api.get_case(7).alerts == ()
    assert session.calls_to("GET", f"{ONE_P}/cases/7/caseAlerts") == []
    case = api.get_case(7, include_alerts=True)
    assert (case.case_id, case.case_type, case.status) == (7, "TEST", "CLOSED")
    assert [(a.alert_group_identifier, a.status) for a in case.alerts] == [("g1", "OPEN"), ("g2", "CLOSE")]

    external = api.get_case(8, include_alerts=True)
    assert (external.case_type, external.alerts) == ("EXTERNAL", ())
    assert models.case_summary_from_json({"id": 9, "type": "Request"}).case_type == "REQUEST"

    with pytest.raises(CaseNotFoundError):
        api.get_case(404)
    with pytest.raises(CaseNotFoundError):
        api.get_case(204)


def test_legacy_list_http_failures_surface_as_api_errors_with_body() -> None:
    session: FakeSession = _session_with_cards()
    session.add("GET", f"{ONE_P}/cases", FakeResponse("database unavailable", HTTPStatus.INTERNAL_SERVER_ERROR))
    session.add("GET", f"{ONE_P}/integrations", FakeResponse("forbidden", HTTPStatus.FORBIDDEN))
    session.add(
        "GET", f"{ONE_P}/integrations/{STAGING_ID}/integrationInstances", FakeResponse("no such", HTTPStatus.NOT_FOUND)
    )
    session.add("GET", f"{ONE_P}/integrations/{STAGING_ID}/actions", FakeResponse("boom", HTTPStatus.BAD_GATEWAY))
    session.add("GET", f"{ONE_P}/cases/7", FakeResponse({"id": 7, "type": "Test", "status": "Opened"}))
    session.add("GET", f"{ONE_P}/cases/7/caseAlerts", FakeResponse("alerts down", HTTPStatus.SERVICE_UNAVAILABLE))
    api: BackendAPI = _api(session)

    with pytest.raises(ApiRequestError, match="List cases failed with HTTP 500: database unavailable"):
        api.list_cases(include_real_cases=False)
    with pytest.raises(ApiRequestError, match="List integrations failed with HTTP 403: forbidden") as error:
        api.get_installed_integrations()
    assert error.value.status_code == HTTPStatus.FORBIDDEN
    with pytest.raises(ApiRequestError, match="List integration instances failed with HTTP 404"):
        api.get_integration_instances("VirusTotal", is_staging=True)
    with pytest.raises(ApiRequestError, match="List deployed actions failed with HTTP 502: boom"):
        api.list_deployed_actions("VirusTotal", is_staging=True)
    assert api.get_case(7).alerts == ()
    with pytest.raises(ApiRequestError, match="List case alerts failed with HTTP 503: alerts down"):
        api.get_case(7, include_alerts=True)


IDE_TEST_URL: str = f"{ROOT}/api/external/v1/ide/TestItem?format=camel"


def test_legacy_execute_ide_action_test_framework_params_and_sentinels() -> None:
    session: FakeSession = _session_with_cards()
    session.add(
        "POST",
        IDE_TEST_URL,
        FakeResponse({
            "output": "Scanned",
            "debugOutput": "INFO ok",
            "resultObjectJson": '{"score": 1}',
            "resultName": "is_success",
            "resultValue": "false",
        }),
        FakeResponse({"output": "Scanned", "debugOutput": "", "resultObjectJson": "{oops", "resultValue": True}),
        FakeResponse({
            "output": "Script did not return expected data. Did you call end_script?",
            "debugOutput": 'Traceback (most recent call last):\n  File "x.py"\nRuntimeError: boom',
            "resultValue": "False",
        }),
        FakeResponse({
            "output": "Testing failed. See DebugOutput for more details.",
            "debugOutput": "Value cannot be null.",
            "resultValue": "False",
            "resultObjectJson": None,
            "resultName": None,
        }),
    )
    api: BackendAPI = _api(session)
    params: tuple[RemoteActionParamDef, ...] = (
        RemoteActionParamDef("Threshold", "STRING", mandatory=True, default_value="1", description=""),
        RemoteActionParamDef("Verbose", "BOOLEAN", mandatory=False, default_value="false", description="Log more"),
        RemoteActionParamDef("Mode", "DDL", mandatory=False, optional_values=("a", "b"), description="Mode"),
    )
    request: IdeActionTestRequest = IdeActionTestRequest(
        prod_id="VirusTotal",
        is_staging=True,
        instance_id=INSTANCE_ID,
        case_id=104,
        action=_action(*params, values={"Threshold": "10"}),
    )

    clean: ActionExecutionResult = api.execute_ide_action_test(request)
    assert clean.status == "success"
    assert (clean.result_json, clean.result_json_raw, clean.result_value) == ({"score": 1}, None, "false")

    (call,) = session.calls_to("POST", IDE_TEST_URL)
    assert call.timeout == (models.CONNECT_TIMEOUT, models.EXECUTE_TIMEOUT)
    body: dict[str, Any] = call.json
    assert body["actionTestScope"] == "All entities"
    assert body["actionTestCaseId"] == 104
    assert body["integrationInstanceId"] == INSTANCE_ID
    ide_item: dict[str, Any] = body["ideItem"]
    assert (ide_item["type"], ide_item["name"], ide_item["integration"]) == (1, "Scan IP", STAGING_ID)
    assert ide_item["script"] == "print('hi')"
    by_name: dict[str, dict[str, Any]] = {p["name"]: p for p in ide_item["parameters"]}
    assert by_name["Threshold"] == {
        "name": "Threshold",
        "defaultValue": "10",
        "type": 2,
        "mode": 1,
        "isMandatory": True,
        "description": "Threshold",
        "optionalValues": [],
    }
    assert (by_name["Verbose"]["type"], by_name["Verbose"]["defaultValue"]) == (0, "false")
    assert (by_name["Mode"]["type"], by_name["Mode"]["defaultValue"]) == (16, "")
    assert by_name["Output Name"] == {
        "name": "Output Name",
        "defaultValue": "is_success",
        "type": 2,
        "mode": 0,
        "isMandatory": True,
    }
    assert (by_name["Polling Timeout"]["defaultValue"], by_name["Polling Timeout"]["mode"]) == ("180", 0)
    assert "Async Polling Interval" not in by_name

    malformed: ActionExecutionResult = api.execute_ide_action_test(request)
    assert (malformed.status, malformed.result_json, malformed.result_json_raw) == ("success", None, "{oops")
    assert malformed.result_value == "True"

    crashed: ActionExecutionResult = api.execute_ide_action_test(request)
    assert crashed.status == "error"
    assert "RuntimeError: boom" in crashed.debug_output

    runner_failed: ActionExecutionResult = api.execute_ide_action_test(request)
    assert runner_failed.status == "error"
    assert runner_failed.error_message == "The IDE test runner failed; see debug_output."
    assert runner_failed.result_name == "is_success"

    async_request: IdeActionTestRequest = IdeActionTestRequest(
        prod_id="VirusTotal",
        is_staging=True,
        instance_id=INSTANCE_ID,
        case_id=104,
        action=_action(is_async=True, timeout_seconds=60),
    )
    api.execute_ide_action_test(async_request)
    async_params: dict[str, str] = {
        p["name"]: p["defaultValue"] for p in session.calls_to("POST", IDE_TEST_URL)[-1].json["ideItem"]["parameters"]
    }
    assert async_params == {
        "Output Name": "is_success",
        "Polling Timeout": "60",
        "Async Polling Interval": "30",
        "Async Action Timeout": "300",
    }


def test_legacy_execute_ping_calls_1p_instance_execute_test() -> None:
    session: FakeSession = _session_with_cards()
    staging_url: str = f"{ONE_P}/integrations/{STAGING_ID}/integrationInstances/{INSTANCE_ID}:executeTest"
    prod_url: str = f"{ONE_P}/integrations/VirusTotal/integrationInstances/{INSTANCE_ID}:executeTest"
    session.add("POST", staging_url, FakeResponse({"successful": True, "message": "OK"}))
    session.add(
        "POST",
        prod_url,
        FakeResponse({"successful": False, "message": "No Ping action"}),
        FakeResponse("Integration instance is not configured", HTTPStatus.BAD_REQUEST),
    )
    api: BackendAPI = _api(session)

    staging = api.execute_ping("VirusTotal", INSTANCE_ID, is_staging=True)
    assert (staging.successful, staging.message) == (True, "OK")
    prod = api.execute_ping("VirusTotal", INSTANCE_ID, is_staging=False)
    assert (prod.successful, prod.message) == (False, "No Ping action")
    with pytest.raises(ApiRequestError, match="HTTP 400: Integration instance is not configured"):
        api.execute_ping("VirusTotal", INSTANCE_ID, is_staging=False)

    assert all(c.timeout == models.PING_HTTP_TIMEOUT == (30, 300) for c in session.calls if c.method == "POST")
    assert all(c.json is None for c in session.calls if c.method == "POST")


EXECUTE_MANUAL_URL: str = f"{ROOT}/api/external/v1/cases/ExecuteManualAction?format=camel"
POLL_URL: str = f"{ROOT}/api/external/v1/cases/GetActionResultById/98765?format=camel"


LEGACY_STATUS_NAMES: dict[int, str] = {
    0: "FAULTED",
    3: "PENDING_USER_INPUT",
    6: "FAULTED_AND_SKIPPED",
    7: "HANDLED_TIMEDOUT",
    8: "UNHANDLED_TIMEDOUT",
    9: "TERMINATED",
    10: "NOT_RUN_AND_SKIPPED",
    11: "PENDING_ACTION_TIMEOUT",
    12: "PENDING_ACTION_TIMEOUT_AND_SKIPPED",
}


def _legacy_result(status: int | None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": 98765,
        "caseId": 104,
        "message": "msg",
        "resultValue": "true",
        "resultJsonObject": "[]",
    }
    if status is not None:
        body["status"] = status
    return body


def _live_request(timeout_seconds: int = 120) -> LiveCaseActionRequest:
    return LiveCaseActionRequest(
        prod_id="VirusTotal",
        instance_id=INSTANCE_ID,
        case_id=104,
        alert_group_identifier="g1",
        action=_action(values={"Threshold": "5"}),
        timeout_seconds=timeout_seconds,
    )


@pytest.mark.parametrize("status_code", [*range(13), 13, 99])
def test_legacy_execute_live_case_action_all_13_integer_statuses_and_unknown(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    monkeypatch.setattr(models.time, "sleep", lambda _seconds: None)
    session: FakeSession = FakeSession()
    session.add("POST", EXECUTE_MANUAL_URL, FakeResponse(_legacy_result(status_code)))
    session.add("GET", POLL_URL, FakeResponse(_legacy_result(2)))
    api: BackendAPI = _api(session)

    result: ActionExecutionResult = api.execute_live_case_action(_live_request())

    (call,) = session.calls_to("POST", EXECUTE_MANUAL_URL)
    assert call.json == {
        "caseId": 104,
        "alertGroupIdentifiers": ["g1"],
        "actionProvider": "Scripts",
        "actionName": "VirusTotal_Scan IP",
        "scope": "All entities",
        "isPredefinedScope": True,
        "targetEntities": [],
        "properties": {
            "IntegrationInstance": INSTANCE_ID,
            "ScriptName": "VirusTotal_Scan IP",
            "ScriptParametersEntityFields": json.dumps({"Threshold": "5"}),
        },
    }
    assert call.timeout == (models.CONNECT_TIMEOUT, models.EXECUTE_TIMEOUT)
    polls = session.calls_to("GET", POLL_URL)
    if status_code in {1, 4, 5, 13}:
        assert [p.timeout for p in polls] == [(models.CONNECT_TIMEOUT, models.POLL_TIMEOUT)]
        assert (result.status, result.engine_status) == ("success", "COMPLETED")
    elif status_code == 2:
        assert polls == []
        assert (result.status, result.engine_status) == ("success", "COMPLETED")
    else:
        assert polls == []
        assert result.status == "error"
        expected: str = LEGACY_STATUS_NAMES.get(status_code, f"UNKNOWN({status_code})")
        assert result.engine_status == expected
    assert result.result_json == []
    assert result.output == "msg"


def test_legacy_execute_live_case_action_polling_timeout_returns_error(monkeypatch: pytest.MonkeyPatch) -> None:
    clock: list[float] = [0.0]
    sleeps: list[float] = []

    def _sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(models.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(models.time, "sleep", _sleep)
    session: FakeSession = FakeSession()
    session.add("POST", EXECUTE_MANUAL_URL, FakeResponse(_legacy_result(1)))
    session.add("GET", POLL_URL, FakeResponse(_legacy_result(1)))
    api: BackendAPI = _api(session)

    result: ActionExecutionResult = api.execute_live_case_action(_live_request(timeout_seconds=5))

    assert result.status == "error"
    assert result.engine_status == "ASYNC_PENDING"
    assert result.error_message is not None
    assert result.error_message.startswith("Action still ASYNC_PENDING after 5s polling timeout; it may still finish")
    assert result.error_code == "API_TIMEOUT"
    polls = session.calls_to("GET", POLL_URL)
    assert sleeps == [2.0, 2.0, 1.0]
    assert len(polls) == 3
    assert [p.timeout for p in polls] == [(30, 18), (30, 16), (30, 15)]
    assert clock[0] == 5.0


def test_legacy_execute_live_case_action_dispatch_504_warns_to_check_case_wall() -> None:
    session: FakeSession = FakeSession()
    session.add("POST", EXECUTE_MANUAL_URL, FakeResponse("Gateway Timeout", status_code=504))
    api: BackendAPI = _api(session)

    with pytest.raises(ApiRequestError) as err:
        api.execute_live_case_action(_live_request(timeout_seconds=180))

    assert err.value.code == "API_TIMEOUT"
    assert "Re-run with a larger --timeout <seconds> (current: 180s)." in err.value.message
    assert "check the case wall in the SecOps UI before re-running" in err.value.message
