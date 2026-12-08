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

"""Contract tests for the `ChronicleClient` execute, case, and instance methods.

Response bodies mirror the Chronicle v1 / v1alpha proto3 JSON shapes (int64
fields as strings, enum values as names).
"""

from __future__ import annotations

import json
from http import HTTPStatus
from typing import TYPE_CHECKING, Any
from unittest import mock

import pytest

from mp.dev_env import chronicle_api, models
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

BASE: str = "https://us-chronicle.googleapis.com/v1/projects/my-proj/locations/us/instances/iid-123"
BASE_ALPHA: str = "https://us-chronicle.googleapis.com/v1alpha/projects/my-proj/locations/us/instances/iid-123"
STAGING_ID: str = "VirusTotal__3f2b1c4e-8d7a-4e21-9b0f-1a2b3c4d5e6f"
INSTANCE_ID: str = "9c1e2d3f-aaaa-bbbb-cccc-0123456789ab"

INTEGRATIONS_PAGE_1: dict[str, Any] = {
    "integrations": [
        {
            "name": f"projects/p/locations/us/instances/i/integrations/{STAGING_ID}",
            "identifier": STAGING_ID,
            "displayName": "VirusTotal",
            "staging": True,
            "productionIdentifier": "VirusTotal",
        }
    ],
    "nextPageToken": "tok-1",
}
INTEGRATIONS_PAGE_2: dict[str, Any] = {
    "integrations": [
        {"name": "projects/p/locations/us/instances/i/integrations/VirusTotal", "identifier": "VirusTotal"},
        {"name": "projects/p/locations/us/instances/i/integrations/Shodan", "displayName": "Shodan Pro"},
    ]
}


def _client(monkeypatch: pytest.MonkeyPatch, session: FakeSession) -> chronicle_api.ChronicleClient:
    monkeypatch.setattr("google.auth.default", lambda scopes=None: (mock.MagicMock(), "proj"))
    monkeypatch.setattr(chronicle_api, "AuthorizedSession", lambda _credentials: session)
    return chronicle_api.ChronicleClient(project="my-proj", location="US", instance="iid-123")


def _session_with_integrations() -> FakeSession:
    session: FakeSession = FakeSession()
    session.add("GET", f"{BASE}/integrations", FakeResponse(INTEGRATIONS_PAGE_1), FakeResponse(INTEGRATIONS_PAGE_2))
    return session


def _param(
    name: str, param_type: str, *, description: str = "Desc", default: str | None = None
) -> RemoteActionParamDef:
    return RemoteActionParamDef(
        name=name, param_type=param_type, mandatory=False, default_value=default, description=description
    )


def _action(
    *parameters: RemoteActionParamDef, values: dict[str, str] | None = None, timeout: int = 180
) -> ActionPayload:
    return ActionPayload(
        display_name="Scan IP",
        script="print('hi')",
        parameters=parameters,
        parameter_values=values or {},
        timeout_seconds=timeout,
    )


def test_chronicle_get_installed_and_resolve_staging_identifier(monkeypatch: pytest.MonkeyPatch) -> None:
    session: FakeSession = _session_with_integrations()
    client: chronicle_api.ChronicleClient = _client(monkeypatch, session)

    installed = client.get_installed_integrations()

    assert [(i.identifier, i.display_name, i.is_staging, i.production_identifier) for i in installed] == [
        (STAGING_ID, "VirusTotal", True, "VirusTotal"),
        ("VirusTotal", "VirusTotal", False, None),
        ("Shodan", "Shodan Pro", False, None),
    ]
    list_calls = session.calls_to("GET", f"{BASE}/integrations")
    assert len(list_calls) == 2
    assert list_calls[1].params is not None
    assert list_calls[1].params["pageToken"] == "tok-1"
    assert all(call.timeout == chronicle_api.DEFAULT_TIMEOUT for call in list_calls)

    session = _session_with_integrations()
    client = _client(monkeypatch, session)
    assert client.resolve_staging_identifier("virustotal") == STAGING_ID

    session = _session_with_integrations()
    client = _client(monkeypatch, session)
    with pytest.raises(StagingNotFoundError, match="Shodan"):
        client.resolve_staging_identifier("Shodan")

    failing: FakeSession = FakeSession()
    failing.add("GET", f"{BASE}/integrations", FakeResponse({"error": "denied"}, HTTPStatus.FORBIDDEN))
    with pytest.raises(ApiRequestError, match=r"List integrations failed with HTTP 403: .*denied"):
        _client(monkeypatch, failing).resolve_staging_identifier("VirusTotal")

    session = _session_with_integrations()
    client = _client(monkeypatch, session)
    assert client.target_integration_id("VirusTotal", is_staging=True) == STAGING_ID
    assert client.target_integration_id("VirusTotal", is_staging=True) == STAGING_ID
    assert client.target_integration_id("VirusTotal", is_staging=False) == "VirusTotal"
    assert len(session.calls_to("GET", f"{BASE}/integrations")) == 2


@pytest.mark.parametrize(("is_staging", "target_id"), [(True, STAGING_ID), (False, "VirusTotal")])
def test_chronicle_get_integration_instances_uses_staging_or_prod_id(
    monkeypatch: pytest.MonkeyPatch,
    *,
    is_staging: bool,
    target_id: str,
) -> None:
    session: FakeSession = _session_with_integrations()
    url: str = f"{BASE}/integrations/{target_id}/integrationInstances"
    session.add(
        "GET",
        url,
        FakeResponse({
            "integrationInstances": [
                {
                    "name": f"projects/p/integrations/{target_id}/integrationInstances/{INSTANCE_ID}",
                    "identifier": INSTANCE_ID,
                    "displayName": "VirusTotal - Default Staging Instance",
                    "environment": "*",
                    "configured": True,
                }
            ],
            "nextPageToken": "next",
        }),
        FakeResponse({
            "integrationInstances": [{"name": "projects/p/integrationInstances/guid-2", "displayName": "B"}]
        }),
    )
    client: chronicle_api.ChronicleClient = _client(monkeypatch, session)

    instances = client.get_integration_instances("VirusTotal", is_staging=is_staging)

    assert [(i.identifier, i.display_name, i.configured, i.environment) for i in instances] == [
        (INSTANCE_ID, "VirusTotal - Default Staging Instance", True, "*"),
        ("guid-2", "B", False, ""),
    ]
    calls = session.calls_to("GET", url)
    assert len(calls) == 2
    assert all(call.timeout == chronicle_api.DEFAULT_TIMEOUT for call in calls)


def test_chronicle_list_and_get_deployed_action_fetches_script_and_params(monkeypatch: pytest.MonkeyPatch) -> None:
    session: FakeSession = FakeSession()
    session.add(
        "GET",
        f"{BASE}/integrations/VirusTotal/actions",
        FakeResponse({
            "actions": [
                {"name": "projects/p/integrations/VirusTotal/actions/4711", "id": "4711", "displayName": "Scan IP"},
                {"name": "projects/p/integrations/VirusTotal/actions/4712", "displayName": "Ping"},
            ]
        }),
    )
    session.add(
        "GET",
        f"{BASE}/integrations/VirusTotal/actions/4711",
        FakeResponse({
            "name": "projects/p/integrations/VirusTotal/actions/4711",
            "id": "4711",
            "displayName": "Scan IP",
            "script": "from SiemplifyAction import SiemplifyAction",
            "scriptResultName": "is_risky",
            "timeoutSeconds": 600,
            "async": True,
            "parameters": [
                {
                    "displayName": "Threshold",
                    "description": "Min score",
                    "mandatory": True,
                    "defaultValue": "5",
                    "type": "STRING",
                },
                {
                    "displayName": "Mode",
                    "description": "",
                    "mandatory": False,
                    "optionalValues": ["fast", "full"],
                    "type": "LIST",
                },
                {"displayName": "Playbook", "type": "WFS_REPOSITORY"},
            ],
        }),
    )
    session.add("GET", f"{BASE}/integrations/VirusTotal/actions/999", FakeResponse({}, HTTPStatus.NOT_FOUND))
    client: chronicle_api.ChronicleClient = _client(monkeypatch, session)

    summaries = client.list_deployed_actions("VirusTotal", is_staging=False)
    assert [(s.identifier, s.display_name) for s in summaries] == [("4711", "Scan IP"), ("4712", "Ping")]

    payload: ActionPayload = client.get_deployed_action("VirusTotal", "4711", is_staging=False)
    assert payload.display_name == "Scan IP"
    assert payload.script == "from SiemplifyAction import SiemplifyAction"
    assert payload.script_result_name == "is_risky"
    assert payload.timeout_seconds == 600
    assert payload.is_async is True
    assert payload.parameters == (
        RemoteActionParamDef("Threshold", "STRING", mandatory=True, default_value="5", description="Min score"),
        RemoteActionParamDef("Mode", "DDL", mandatory=False, optional_values=("fast", "full")),
        RemoteActionParamDef("Playbook", "PLAYBOOK_NAME", mandatory=False),
    )
    assert payload.parameter_values == {}

    with pytest.raises(ActionNotFoundError, match="999"):
        client.get_deployed_action("VirusTotal", "999", is_staging=False)


def test_chronicle_execute_ping_returns_result_with_300s_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    session: FakeSession = _session_with_integrations()
    url: str = f"{BASE}/integrations/{STAGING_ID}/integrationInstances/{INSTANCE_ID}:executeTest"
    session.add(
        "POST",
        url,
        FakeResponse({"successful": True, "message": "Connection established"}),
        FakeResponse({"message": "Integration has no Ping action"}),
        FakeResponse({"error": {"message": "Integration instance is not configured"}}, HTTPStatus.BAD_REQUEST),
    )
    client: chronicle_api.ChronicleClient = _client(monkeypatch, session)

    ok = client.execute_ping("VirusTotal", INSTANCE_ID, is_staging=True)
    assert (ok.successful, ok.message) == (True, "Connection established")

    missing = client.execute_ping("VirusTotal", INSTANCE_ID, is_staging=True)
    assert (missing.successful, missing.message) == (False, "Integration has no Ping action")

    with pytest.raises(ApiRequestError, match="not configured") as error:
        client.execute_ping("VirusTotal", INSTANCE_ID, is_staging=True)
    assert error.value.status_code == HTTPStatus.BAD_REQUEST

    calls = session.calls_to("POST", url)
    assert len(calls) == 3
    assert all(call.timeout == models.PING_HTTP_TIMEOUT == (30, 300) for call in calls)
    assert all(call.json == {} for call in calls)


def test_chronicle_list_and_get_case_filters_and_parses_case_id_from_name(monkeypatch: pytest.MonkeyPatch) -> None:
    session: FakeSession = FakeSession()
    session.add(
        "GET",
        f"{BASE}/cases",
        FakeResponse({
            "cases": [
                {
                    "name": "projects/p/locations/us/instances/i/cases/104",
                    "displayName": "Phishing test",
                    "type": "TEST",
                    "status": "OPENED",
                    "environment": "Default Environment",
                    "priority": "PRIORITY_MEDIUM",
                    "createTime": "1763892000000",
                }
            ]
        }),
    )
    session.add(
        "GET",
        f"{BASE}/cases/104",
        FakeResponse({
            "name": "projects/p/locations/us/instances/i/cases/104",
            "displayName": "Phishing test",
            "type": "TEST",
            "status": "OPENED",
            "environment": "Default Environment",
        }),
    )
    session.add(
        "GET",
        f"{BASE}/cases/104/caseAlerts",
        FakeResponse({
            "caseAlerts": [
                {
                    "name": "projects/p/cases/104/caseAlerts/456",
                    "identifier": "PHISHING_8F2E",
                    "alertGroupIdentifier": "PHISHING_8F2E_grp",
                    "displayName": "Phishing",
                    "status": "OPEN",
                },
                {"identifier": "OLD", "alertGroupIdentifier": "OLD_grp", "status": "CLOSE"},
            ]
        }),
    )
    session.add("GET", f"{BASE}/cases/5", FakeResponse({"error": "not found"}, HTTPStatus.NOT_FOUND))
    client: chronicle_api.ChronicleClient = _client(monkeypatch, session)

    cases = client.list_cases(include_real_cases=False, limit=5)
    assert [(c.case_id, c.title, c.case_type, c.status, c.environment, c.priority, c.create_time) for c in cases] == [
        (104, "Phishing test", "TEST", "OPENED", "Default Environment", "PRIORITY_MEDIUM", "1763892000000")
    ]
    client.list_cases(include_real_cases=True)
    list_calls = session.calls_to("GET", f"{BASE}/cases")
    assert list_calls[0].params == {
        "filter": "type='TEST' and status='OPENED'",
        "orderBy": "createTime desc",
        "pageSize": 5,
    }
    assert list_calls[1].params == {"filter": "status='OPENED'", "orderBy": "createTime desc", "pageSize": 20}

    assert client.get_case(104).alerts == ()
    assert session.calls_to("GET", f"{BASE}/cases/104/caseAlerts") == []
    case = client.get_case(104, include_alerts=True)
    assert (case.case_id, case.case_type, case.status) == (104, "TEST", "OPENED")
    assert [(a.alert_group_identifier, a.status, a.identifier, a.display_name) for a in case.alerts] == [
        ("PHISHING_8F2E_grp", "OPEN", "PHISHING_8F2E", "Phishing"),
        ("OLD_grp", "CLOSE", "OLD", ""),
    ]

    with pytest.raises(CaseNotFoundError, match="Case 5"):
        client.get_case(5)


ALL_PARAM_TYPE_MAPPINGS: list[tuple[str, str]] = [
    ("DDL", "LIST"),
    ("MULTI_CHOICE_PARAMETER", "MULTIPLE_CHOICE_PARAMETER"),
    ("PLAYBOOK_NAME", "WFS_REPOSITORY"),
    ("USER", "USER_REPOSITORY"),
    ("STAGE", "STAGES_REPOSITORY"),
    ("CLOSE_CASE_REASONS", "CLOSE_CASE_REASON_REPOSITORY"),
    ("CLOSE_ROOT_CAUSE", "CLOSE_CASE_ROOT_CAUSE_REPOSITORY"),
    ("CASE_PRIORITIES", "PRIORITIES_REPOSITORY"),
    ("TIME_SPAN_SECONDS", "STRING"),
    ("NULL", "STRING"),
    ("BOOLEAN", "BOOLEAN"),
    ("PASSWORD", "PASSWORD"),
]


def test_chronicle_execute_ide_action_test_maps_all_action_param_types_and_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session: FakeSession = _session_with_integrations()
    url: str = f"{BASE}/integrations/{STAGING_ID}/actions:executeTest"
    session.add("POST", url, FakeResponse({"output": "done", "debugOutput": "", "resultName": "is_success"}))
    client: chronicle_api.ChronicleClient = _client(monkeypatch, session)
    params: list[RemoteActionParamDef] = [
        _param(f"P_{mp_type}", mp_type, description="" if mp_type == "DDL" else "Desc", default="d")
        for mp_type, _ in ALL_PARAM_TYPE_MAPPINGS
    ]
    action: ActionPayload = _action(*params, values={"P_BOOLEAN": "true"})

    client.execute_ide_action_test(
        IdeActionTestRequest(prod_id="VirusTotal", is_staging=True, instance_id=INSTANCE_ID, case_id=104, action=action)
    )

    (call,) = session.calls_to("POST", url)
    assert call.timeout == (models.CONNECT_TIMEOUT, models.EXECUTE_TIMEOUT)
    body: dict[str, Any] = call.json
    assert body["scope"] == "All entities"
    assert body["testCaseId"] == 104
    assert body["integrationInstanceId"] == INSTANCE_ID
    sent_action: dict[str, Any] = body["action"]
    assert sent_action["displayName"] == "Scan IP"
    assert sent_action["script"] == "print('hi')"
    assert sent_action["scriptResultName"] == "is_success"
    assert sent_action["timeoutSeconds"] == 180
    assert sent_action["async"] is False
    assert sent_action["asyncPollingIntervalSeconds"] == 30
    assert sent_action["asyncTotalTimeoutSeconds"] == 300
    assert [(p["displayName"], p["type"]) for p in sent_action["parameters"]] == [
        (f"P_{mp_type}", gcp_type) for mp_type, gcp_type in ALL_PARAM_TYPE_MAPPINGS
    ]
    assert all(p["description"] for p in sent_action["parameters"])
    assert sent_action["parameters"][0]["description"] == "P_DDL"
    by_name: dict[str, dict[str, Any]] = {p["displayName"]: p for p in sent_action["parameters"]}
    assert by_name["P_BOOLEAN"]["defaultValue"] == "true"
    assert by_name["P_USER"]["defaultValue"] == "d"
    assert by_name["P_USER"]["mandatory"] is False
    assert by_name["P_USER"]["optionalValues"] == []

    long_action: ActionPayload = _action(timeout=300)
    client.execute_ide_action_test(
        IdeActionTestRequest(
            prod_id="VirusTotal", is_staging=True, instance_id=INSTANCE_ID, case_id=1, action=long_action
        )
    )
    second = session.calls_to("POST", url)[1]
    assert second.timeout == (models.CONNECT_TIMEOUT, 300 + models.EXECUTION_HTTP_MARGIN_SECONDS)
    assert second.json["action"]["asyncTotalTimeoutSeconds"] == 300


@pytest.mark.parametrize(
    "sentinel",
    [
        "Traceback (most recent call last):",
        "Script did not return expected data",
        "PythonProcess Has timed out",
        "Unknown error running",
    ],
)
@pytest.mark.parametrize("field", ["output", "debugOutput"])
def test_chronicle_execute_ide_action_test_sentinels_and_malformed_result_json(
    monkeypatch: pytest.MonkeyPatch,
    sentinel: str,
    field: str,
) -> None:
    session: FakeSession = FakeSession()
    url: str = f"{BASE}/integrations/VirusTotal/actions:executeTest"
    session.add(
        "POST",
        url,
        FakeResponse({
            "output": "Scanned 2 IPs",
            "debugOutput": "File [/tmp/x.py] ok",
            "resultJson": '{"EntityResults": []}',
            "resultName": "is_success",
        }),
        FakeResponse({"output": "Scanned", "resultJson": "{not json"}),
        FakeResponse({"output": "x", "debugOutput": "y", field: f"before\n{sentinel}\nafter"}),
    )
    client: chronicle_api.ChronicleClient = _client(monkeypatch, session)
    request: IdeActionTestRequest = IdeActionTestRequest(
        prod_id="VirusTotal", is_staging=False, instance_id=INSTANCE_ID, case_id=104, action=_action()
    )

    clean: ActionExecutionResult = client.execute_ide_action_test(request)
    assert clean.status == "success"
    assert clean.output == "Scanned 2 IPs"
    assert clean.debug_output == "File [/tmp/x.py] ok"
    assert clean.result_json == {"EntityResults": []}
    assert clean.result_json_raw is None
    assert clean.result_name == "is_success"
    assert clean.result_value is None
    assert clean.error_message is None

    malformed: ActionExecutionResult = client.execute_ide_action_test(request)
    assert malformed.status == "success"
    assert malformed.result_json is None
    assert malformed.result_json_raw == "{not json"
    assert malformed.result_name == "is_success"

    crashed: ActionExecutionResult = client.execute_ide_action_test(request)
    assert crashed.status == "error"
    assert crashed.error_message is not None


PENDING: set[str] = {"ASYNC_PENDING", "PENDING_PREVIOUS_STEPS", "PENDING_RETRY", "STARTED"}


def _manual_result(status: str | None, *, result_id: str = "98765") -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": result_id,
        "caseId": "104",
        "message": f"status {status}",
        "resultValue": "true",
        "resultJsonObject": '[{"Entity": "1.1.1.1"}]',
    }
    if status is not None:
        body["status"] = status
    return body


def _live_request() -> LiveCaseActionRequest:
    return LiveCaseActionRequest(
        prod_id="VirusTotal",
        instance_id=INSTANCE_ID,
        case_id=104,
        alert_group_identifier="PHISHING_8F2E_grp",
        action=_action(values={"Threshold": "5"}),
        timeout_seconds=120,
        poll_interval_seconds=2.0,
    )


CHRONICLE_ACTION_STATUSES: list[str] = [
    "FAULTED",
    "ASYNC_PENDING",
    "COMPLETED",
    "PENDING_USER_INPUT",
    "PENDING_PREVIOUS_STEPS",
    "STARTED",
    "FAULTED_AND_SKIPPED",
    "HANDLED_TIMEDOUT",
    "UNHANDLED_TIMEDOUT",
    "TERMINATED",
    "NOT_RUN_AND_SKIPPED",
    "PENDING_ACTION_TIMEOUT",
    "PENDING_ACTION_TIMEOUT_AND_SKIPPED",
]


@pytest.mark.parametrize("status", [*CHRONICLE_ACTION_STATUSES, "PENDING_RETRY", "SOMETHING_NEW", None])
def test_chronicle_execute_live_case_action_all_13_statuses_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
    status: str | None,
) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr(models.time, "sleep", sleeps.append)
    session: FakeSession = FakeSession()
    execute_url: str = f"{BASE_ALPHA}/legacyCases:executeManualAction"
    poll_url: str = f"{BASE_ALPHA}/legacyCases:getActionResultById"
    session.add("POST", execute_url, FakeResponse(_manual_result(status)))
    session.add("GET", poll_url, FakeResponse(_manual_result("COMPLETED")))
    client: chronicle_api.ChronicleClient = _client(monkeypatch, session)

    result: ActionExecutionResult = client.execute_live_case_action(_live_request())

    (execute_call,) = session.calls_to("POST", execute_url)
    body: dict[str, Any] = execute_call.json
    assert body["caseId"] == 104
    assert body["alertGroupIdentifiers"] == ["PHISHING_8F2E_grp"]
    assert body["actionProvider"] == "Scripts"
    assert body["actionName"] == "VirusTotal_Scan IP"
    assert body["scope"] == "All entities"
    assert body["isPredefinedScope"] is True
    assert body["targetEntities"] == []
    assert body["properties"] == {
        "IntegrationInstance": INSTANCE_ID,
        "ScriptName": "VirusTotal_Scan IP",
        "ScriptParametersEntityFields": json.dumps({"Threshold": "5"}),
    }
    assert execute_call.timeout == (models.CONNECT_TIMEOUT, models.EXECUTE_TIMEOUT)

    poll_calls = session.calls_to("GET", poll_url)
    if status in PENDING:
        assert [(c.params, c.timeout) for c in poll_calls] == [
            ({"resultIdStr": "98765"}, (models.CONNECT_TIMEOUT, models.POLL_TIMEOUT))
        ]
        assert sleeps == [2.0]
        assert result.status == "success"
        assert result.engine_status == "COMPLETED"
    else:
        assert poll_calls == []
        assert sleeps == []
        expected_ok: bool = status == "COMPLETED"
        assert result.status == ("success" if expected_ok else "error")
        expected_status: str = {None: "FAULTED", "SOMETHING_NEW": "UNKNOWN(SOMETHING_NEW)"}.get(status, status or "")
        assert result.engine_status == expected_status
        if not expected_ok:
            assert result.error_message == f"Action finished with status {expected_status}."

    assert result.result_value == "true"
    assert result.result_json == [{"Entity": "1.1.1.1"}]


def test_chronicle_execute_live_case_action_polling_deadline_expires(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    clock: list[float] = [0.0]

    def _sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(models.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(models.time, "sleep", _sleep)
    caplog.set_level("INFO", logger=models.logger.name)
    session: FakeSession = FakeSession()
    session.add("POST", f"{BASE_ALPHA}/legacyCases:executeManualAction", FakeResponse(_manual_result("ASYNC_PENDING")))
    session.add("GET", f"{BASE_ALPHA}/legacyCases:getActionResultById", FakeResponse(_manual_result("STARTED")))
    client: chronicle_api.ChronicleClient = _client(monkeypatch, session)

    result: ActionExecutionResult = client.execute_live_case_action(_live_request())

    assert result.status == "error"
    assert result.engine_status == "STARTED"
    assert result.error_message == (
        "Action still STARTED after 120s polling timeout; it may still finish on the platform (check the case wall "
        "in the SecOps UI before re-running, or pass a larger --timeout next time)."
    )
    assert result.error_code == "API_TIMEOUT"
    assert result.result_name == "is_success"
    assert len(session.calls_to("GET", f"{BASE_ALPHA}/legacyCases:getActionResultById")) == 60
    assert clock[0] == 120.0
    heartbeats: list[str] = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Action still")]
    assert heartbeats == [f"Action still STARTED ({s}s elapsed, timeout=120s)..." for s in (30, 60, 90, 120)]
