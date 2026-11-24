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

"""End-to-end `mp execute ping` and `mp execute action` flows through the root CLI, with zero local files."""

from __future__ import annotations

import dataclasses
import json
import sys
from typing import TYPE_CHECKING, Any

import pytest
import requests
from typer.testing import CliRunner

import mp.core.config
from mp.dev_env import utils as dev_env_utils
from mp.dev_env.errors import ApiRequestError, GuardrailBlockedError
from mp.dev_env.models import (
    ActionExecutionResult,
    ActionPayload,
    CaseAlertInfo,
    CaseSummary,
    IdeActionTestRequest,
    InstalledIntegrationInfo,
    IntegrationInstanceInfo,
    LiveCaseActionRequest,
    PingExecutionResult,
    RemoteActionParamDef,
)
from mp.execute import display
from mp.execute.flow import action as action_flow
from mp.execute.flow import common
from mp.telemetry import constants as telemetry_constants
from test_mp.cli_fakes import OUTDATED_VERSION_WARNING, FakeUpdateChecker

from .fake_client import PROD_ID, PROD_INSTANCE, STAGING_ID, STAGING_INSTANCE, FakeDevEnvClient, make_case

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    import typer
    from typer.testing import Result

    from mp.dev_env.interfaces import DevEnvClient

OPEN_ALERT: CaseAlertInfo = CaseAlertInfo(alert_group_identifier="grp-a", status="OPEN", identifier="a")
API_ROOT: str = "API Root=https://api.test"
PING_ACTION: ActionPayload = ActionPayload(
    display_name="Ping",
    script="remote ping script",
    parameters=(RemoteActionParamDef("API Root", "STRING", mandatory=True),),
)
REAL_CONNECT_CLIENT: Callable[[], DevEnvClient] = common.connect_client
CUSTOM_ID: str = "CustomEdr"
CUSTOM_STAGING_ID: str = "CustomEdr__0f0f0f0f-1111-4222-8333-444444444444"


@dataclasses.dataclass
class _Harness:
    app: typer.Typer
    client: FakeDevEnvClient
    monkeypatch: pytest.MonkeyPatch

    def invoke(self, *args: str) -> Result:
        self.monkeypatch.setattr(sys, "argv", ["mp", *args])
        return CliRunner().invoke(self.app, list(args))

    def call_names(self) -> list[str]:
        return [name for name, _ in self.client.calls]


@pytest.fixture
def harness(monkeypatch: pytest.MonkeyPatch, isolated_root_app: typer.Typer, tmp_path: Path) -> _Harness:
    client: FakeDevEnvClient = FakeDevEnvClient(
        cases=[make_case(101, create_time="100"), make_case(102, create_time="200")],
        deployed_actions={"11": PING_ACTION},
    )
    # No local repository at all: `mp execute` must resolve everything remotely.
    monkeypatch.setattr(mp.core.config, "get_marketplace_path", lambda: tmp_path / "no_repo")
    monkeypatch.setattr(common, "connect_client", lambda: client)
    return _Harness(app=isolated_root_app, client=client, monkeypatch=monkeypatch)


def _json(result: Result) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(result.stdout)
    assert result.stdout.count("\n") == 1
    return document


def test_telemetry_name_mapper_registers_execute_commands_and_excludes_secrets(
    harness: _Harness,
    no_telemetry: list[Any],
) -> None:
    assert telemetry_constants.NAME_MAPPER["execute_action"] == "execute action"
    assert telemetry_constants.NAME_MAPPER["execute_ping"] == "execute ping"
    for secret in ("param", "run_config", "case_id", "instance", "alert_id", "yes"):
        assert secret not in telemetry_constants.ALLOWED_COMMAND_ARGUMENTS

    ping = harness.invoke("execute", "ping", "mock_integration", "--instance", STAGING_INSTANCE.display_name, "--json")
    action = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "-p", "API Root=secret-value", "--case-id", "101", "--json"
    )

    assert (ping.exit_code, action.exit_code) == (0, 0), (ping.stdout, action.stdout)
    assert [payload.command for payload in no_telemetry] == ["execute ping", "execute action"]
    for payload in no_telemetry:
        assert "secret" not in (payload.command_args or "")
        assert STAGING_INSTANCE.display_name not in (payload.command_args or "")
        assert "101" not in (payload.command_args or "")


def test_execute_ping_staging_production_and_run_config_flows(harness: _Harness, tmp_path: Path) -> None:
    result: Result = harness.invoke("execute", "ping", "mock_integration", "--json")
    assert result.exit_code == 0, result.stdout
    document: dict[str, Any] = _json(result)
    assert tuple(document) == display.PING_RESULT_KEYS
    assert (document["status"], document["environment"], document["successful"]) == ("success", "staging", True)
    assert (document["integration"], document["target_integration_id"]) == (PROD_ID, STAGING_ID)
    assert document["instance_id"] == STAGING_INSTANCE.identifier
    assert harness.client.called("execute_ping") == [(STAGING_ID, STAGING_INSTANCE.identifier)]

    harness.client.ping_result = PingExecutionResult(successful=False, message="Integration has no Ping action")
    failed: Result = harness.invoke("execute", "ping", "mock_integration", "--json")
    assert failed.exit_code == 1
    assert _json(failed)["error"] == {"code": "PING_FAILED", "message": "Integration has no Ping action"}

    harness.client.ping_result = PingExecutionResult(successful=True, message="ok")
    second: IntegrationInstanceInfo = dataclasses.replace(STAGING_INSTANCE, identifier="g2", display_name="Second")
    harness.client.staging_instances = [STAGING_INSTANCE, second]
    run_yaml: Path = tmp_path / "run.yaml"
    run_yaml.write_text("instance: Second\ncase_id: 5\nparameters:\n  X: 1\nlive_case: false\n", encoding="utf-8")
    from_yaml: Result = harness.invoke("execute", "ping", "mock_integration", "-f", str(run_yaml), "--json")
    assert from_yaml.exit_code == 0, from_yaml.stdout
    assert _json(from_yaml)["instance_id"] == "g2"

    ambiguous: Result = harness.invoke("execute", "ping", "mock_integration", "--json")
    assert ambiguous.exit_code == 1
    assert _json(ambiguous)["error"]["code"] == "AMBIGUOUS_INSTANCE"

    prod_blocked: Result = harness.invoke("execute", "ping", "mock_integration", "--prod", "--json")
    assert prod_blocked.exit_code == 3
    assert _json(prod_blocked)["status"] == "blocked"

    prod: Result = harness.invoke("execute", "ping", "Mock Integration", "--prod", "-y", "--json")
    assert prod.exit_code == 0, prod.stdout
    prod_document: dict[str, Any] = _json(prod)
    assert (prod_document["environment"], prod_document["instance_id"]) == ("production", PROD_INSTANCE.identifier)
    assert (prod_document["integration"], prod_document["target_integration_id"]) == (PROD_ID, PROD_ID)
    assert "get_integration_details" not in harness.call_names()


def test_execute_action_list_cases_default_and_allow_real_case(harness: _Harness) -> None:
    harness.client.cases += [
        make_case(201, case_type="EXTERNAL", create_time="300"),
        make_case(202, case_type="REQUEST", create_time="50"),
        make_case(203, status="CLOSED", create_time="400"),
    ]
    tests_only: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "--list-cases", "--json")
    assert tests_only.exit_code == 0, tests_only.stdout
    document: dict[str, Any] = _json(tests_only)
    assert tuple(document) == display.LIST_CASES_KEYS
    assert (document["status"], document["command"], document["include_real_cases"]) == ("success", "list_cases", False)
    assert [c["case_id"] for c in document["cases"]] == [102, 101]
    assert set(document["cases"][0]) == {
        "case_id",
        "title",
        "case_type",
        "status",
        "environment",
        "priority",
        "create_time",
    }
    assert harness.call_names() == ["list_cases"]

    blocked: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "--list-cases", "--allow-real-case", "--json"
    )
    assert blocked.exit_code == 3
    assert _json(blocked)["command"] == "list_cases"

    everything: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "--list-cases", "--allow-real-case", "--yes", "--json"
    )
    assert everything.exit_code == 0, everything.stdout
    real: dict[str, Any] = _json(everything)
    assert real["include_real_cases"] is True
    assert [(c["case_id"], c["case_type"]) for c in real["cases"]] == [
        (201, "EXTERNAL"),
        (102, "TEST"),
        (101, "TEST"),
        (202, "REQUEST"),
    ]

    human: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "--list-cases")
    assert human.exit_code == 0
    assert "102" in human.stdout


@pytest.mark.parametrize("case_type", ["EXTERNAL", "REQUEST"])
def test_execute_action_preflight_blocks_non_test_or_closed_case_before_dispatch(
    harness: _Harness, case_type: str
) -> None:
    harness.client.cases = [make_case(300, case_type=case_type), make_case(301, status="CLOSED")]

    blocked: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--case-id", "300", "--json"
    )
    assert blocked.exit_code == 3, blocked.stdout
    document: dict[str, Any] = _json(blocked)
    assert (document["status"], document["error"]["code"]) == ("blocked", "GUARDRAIL_BLOCKED")
    assert case_type in document["error"]["message"]

    unconfirmed: Result = harness.invoke(
        "execute",
        "action",
        "mock_integration",
        "Ping",
        "-p",
        API_ROOT,
        "--case-id",
        "300",
        "--allow-real-case",
        "--json",
    )
    assert unconfirmed.exit_code == 3

    closed: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--case-id", "301", "--json"
    )
    assert closed.exit_code == 1
    assert _json(closed)["error"]["code"] == "CASE_NOT_FOUND"

    harness.client.cases = [make_case(300, case_type=case_type)]
    no_test_case: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--json")
    assert no_test_case.exit_code == 1
    assert "No open TEST case" in _json(no_test_case)["error"]["message"]
    assert harness.client.called("execute_ide_action_test") == []
    assert harness.client.called("get_integration_instances") == []

    prompts: list[str] = []

    def _decline(reason: str, *, yes: bool, json_mode: bool) -> None:
        prompts.append(reason)
        raise GuardrailBlockedError(reason)

    with harness.monkeypatch.context() as patch:
        patch.setattr(action_flow, "require_confirmation", _decline)
        declined: Result = harness.invoke(
            "execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--case-id", "300", "--allow-real-case"
        )
    assert declined.exit_code == 3
    assert prompts == [f"Run 'Ping' on non-test case 300 ('Case 300', type={case_type})?"]

    allowed: Result = harness.invoke(
        "execute",
        "action",
        "mock_integration",
        "Ping",
        "-p",
        API_ROOT,
        "--case-id",
        "300",
        "--allow-real-case",
        "--yes",
        "--json",
    )
    assert allowed.exit_code == 0, allowed.stdout
    assert _json(allowed)["case_type"] == case_type
    assert len(harness.client.called("execute_ide_action_test")) == 1


def test_execute_action_rejects_bad_parameters_before_any_case_or_instance_call(
    harness: _Harness, tmp_path: Path
) -> None:
    no_equals: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "-p", "API Root", "--json")
    assert no_equals.exit_code == 1
    bad_yaml: Path = tmp_path / "bad.yaml"
    bad_yaml.write_text("yes: true\n", encoding="utf-8")
    bad_config: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "-f", str(bad_yaml), "--json")
    assert bad_config.exit_code == 1
    assert _json(bad_config)["error"]["code"] == "INVALID_PARAMETER"
    legacy_yaml: Path = tmp_path / "legacy.yaml"
    legacy_yaml.write_text("no_push: true\nbuilt: true\n", encoding="utf-8")
    legacy_config: Result = harness.invoke("execute", "ping", "mock_integration", "-f", str(legacy_yaml), "--json")
    assert legacy_config.exit_code == 1
    assert "no_push" in _json(legacy_config)["error"]["message"]
    assert harness.client.calls == []

    unknown: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "-p", "UnknownParam=1", "--json")
    assert unknown.exit_code == 1
    document: dict[str, Any] = _json(unknown)
    assert document["error"]["code"] == "INVALID_PARAMETER"
    assert "'API Root'" in document["error"]["message"]

    missing_mandatory: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "--json")
    assert missing_mandatory.exit_code == 1
    assert "API Root" in _json(missing_mandatory)["error"]["message"]

    unknown_action: Result = harness.invoke("execute", "action", "mock_integration", "Enrich IP", "--json")
    assert unknown_action.exit_code == 1
    assert _json(unknown_action)["error"]["code"] == "ACTION_NOT_FOUND"

    assert set(harness.call_names()) <= {
        "get_installed_integrations",
        "resolve_staging_identifier",
        "list_deployed_actions",
        "get_deployed_action",
    }


def test_execute_reports_not_installed_and_missing_staging_copy_with_push_hints(harness: _Harness) -> None:
    missing: Result = harness.invoke("execute", "action", "nope", "Ping", "--json")
    assert missing.exit_code == 1
    error: dict[str, str] = _json(missing)["error"]
    assert error["code"] == "INTEGRATION_NOT_FOUND"
    assert "mp push integration nope --staging" in error["message"]

    harness.client.has_staging = False
    no_staging_ping: Result = harness.invoke("execute", "ping", "mock_integration", "--json")
    assert no_staging_ping.exit_code == 1
    staging_error: dict[str, str] = _json(no_staging_ping)["error"]
    assert staging_error["code"] == "STAGING_NOT_FOUND"
    assert f"mp push integration {PROD_ID} --staging" in staging_error["message"]
    no_staging_action: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--json"
    )
    assert _json(no_staging_action)["error"]["code"] == "STAGING_NOT_FOUND"

    production_still_works: Result = harness.invoke("execute", "ping", "mock_integration", "--prod", "-y", "--json")
    assert production_still_works.exit_code == 0, production_still_works.stdout


def test_remote_only_custom_integration_runs_from_staging_with_zero_local_files(harness: _Harness) -> None:
    harness.client.extra_installed = [
        InstalledIntegrationInfo(CUSTOM_STAGING_ID, "Custom EDR", is_staging=True, production_identifier=CUSTOM_ID)
    ]
    harness.client.deployed_actions = {
        "21": ActionPayload(
            display_name="Isolate Host",
            script="isolate()",
            parameters=(RemoteActionParamDef("Threshold", "INTEGER", mandatory=False, default_value="1"),),
        )
    }

    for name in ("CustomEdr", "custom_edr", "Custom EDR"):
        action: Result = harness.invoke(
            "execute", "action", name, "isolate_host", "-p", "Threshold=5", "--case-id", "101", "--json"
        )
        assert action.exit_code == 0, action.stdout
        document: dict[str, Any] = _json(action)
        assert (document["integration"], document["target_integration_id"]) == (CUSTOM_ID, CUSTOM_STAGING_ID)
        assert document["action"] == "Isolate Host"
    ((target_id, request), *_) = harness.client.called("execute_ide_action_test")
    assert target_id == CUSTOM_STAGING_ID
    assert (request.action.script, request.action.parameter_values) == ("isolate()", {"Threshold": "5"})

    for name in ("custom edr", CUSTOM_STAGING_ID):
        ping: Result = harness.invoke("execute", "ping", name, "--json")
        assert ping.exit_code == 0, ping.stdout
        assert (_json(ping)["integration"], _json(ping)["target_integration_id"]) == (CUSTOM_ID, CUSTOM_STAGING_ID)

    harness.client.calls.clear()
    production: Result = harness.invoke("execute", "action", CUSTOM_ID, "Isolate Host", "--prod", "-y", "--json")
    assert production.exit_code == 1
    prod_error: dict[str, str] = _json(production)["error"]
    assert prod_error["code"] == "INTEGRATION_NOT_FOUND"
    assert "exists only in Staging and is not installed in Production" in prod_error["message"]
    assert harness.call_names() == ["get_installed_integrations"]


def test_folder_style_queries_match_remote_identifiers_without_a_local_checkout(harness: _Harness) -> None:
    harness.client.has_production = False
    harness.client.has_staging = False
    harness.client.extra_installed = [
        InstalledIntegrationInfo("HTTP", "HTTP"),
        InstalledIntegrationInfo("HTTP__g1", "HTTP", is_staging=True, production_identifier="HTTP"),
    ]

    for query in ("http_integration", "HTTP", "http"):
        result: Result = harness.invoke("execute", "ping", query, "--json")
        assert result.exit_code == 0, result.stdout
        assert _json(result)["target_integration_id"] == "HTTP__g1"


def test_execute_action_default_auto_selects_newest_test_case_and_runs_the_deployed_ide_action(
    harness: _Harness,
) -> None:
    harness.client.ide_result = ActionExecutionResult(
        status="success",
        output="IP is benign",
        debug_output="INFO run",
        result_name="is_success",
        result_value="false",
        result_json={"score": 0},
    )
    result: Result = harness.invoke("execute", "action", "mock_integration", "ping", "-p", API_ROOT, "--json")

    assert result.exit_code == 0, result.stdout
    document: dict[str, Any] = _json(result)
    assert tuple(document) == display.ACTION_RESULT_KEYS
    assert document == {
        "status": "success",
        "command": "execute_action",
        "environment": "staging",
        "engine": "ide",
        "integration": PROD_ID,
        "target_integration_id": STAGING_ID,
        "action": "Ping",
        "instance_id": STAGING_INSTANCE.identifier,
        "case_id": 102,
        "case_type": "TEST",
        "alert_ids": [],
        "result_name": "is_success",
        "result_value": "false",
        "output": "IP is benign",
        "result_json": {"score": 0},
        "result_json_raw": None,
        "debug_output": "INFO run",
        "error": None,
        "duration_ms": document["duration_ms"],
    }
    assert isinstance(document["duration_ms"], int)
    names: list[str] = harness.call_names()
    assert names.index("get_deployed_action") < names.index("list_cases") < names.index("get_integration_instances")
    assert harness.client.called("list_deployed_actions") == [STAGING_ID]
    assert harness.client.called("get_case") == []
    ((target_id, request),) = harness.client.called("execute_ide_action_test")
    assert target_id == STAGING_ID
    assert isinstance(request, IdeActionTestRequest)
    assert (request.case_id, request.instance_id, request.is_staging) == (102, STAGING_INSTANCE.identifier, True)
    assert (request.action.display_name, request.action.script) == ("Ping", "remote ping script")
    assert request.action.parameter_values == {"API Root": "https://api.test"}
    assert request.action.timeout_seconds == 180

    harness.client.ide_result = ActionExecutionResult(
        status="error", debug_output="Traceback ...", error_message="crash"
    )
    crashed: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--json")
    assert crashed.exit_code == 1
    assert _json(crashed)["error"] == {"code": "ACTION_FAILED", "message": "crash"}

    human: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "-p", API_ROOT)
    assert human.exit_code == 1
    assert "Traceback ..." in human.stdout
    assert "Error [ACTION_FAILED]: crash" in human.stderr


def test_execute_action_run_config_and_live_case_alert_targeting(  # ruff:ignore[too-many-locals]
    harness: _Harness, tmp_path: Path
) -> None:
    harness.client.deployed_actions = {
        "11": ActionPayload(
            display_name="Ping",
            script="remote script",
            parameters=(RemoteActionParamDef("API Root", "STRING", mandatory=True, default_value="https://remote"),),
            timeout_seconds=600,
        ),
        "12": ActionPayload(display_name="Enrich IP", script="other"),
    }
    run_yaml: Path = tmp_path / "run.yaml"
    run_yaml.write_text("timeout: 60\nparameters:\n  API Root: https://yaml\n", encoding="utf-8")
    from_yaml: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "-f", str(run_yaml), "-p", "API Root=https://cli", "--json"
    )
    assert from_yaml.exit_code == 0, from_yaml.stdout
    assert harness.client.called("get_deployed_action") == [(STAGING_ID, "11")]
    ((_, request),) = harness.client.called("execute_ide_action_test")
    assert request.action.script == "remote script"
    assert request.action.parameter_values == {"API Root": "https://cli"}
    assert request.action.timeout_seconds == 60

    open_a: CaseAlertInfo = CaseAlertInfo(alert_group_identifier="grp-a", status="OPEN", identifier="a")
    open_b: CaseAlertInfo = CaseAlertInfo(alert_group_identifier="grp-b", status="OPEN", identifier="b")
    closed: CaseAlertInfo = CaseAlertInfo(alert_group_identifier="grp-c", status="CLOSE", identifier="c")
    harness.client.cases = [
        make_case(500, create_time="900", alerts=(closed, open_a, open_b)),
        make_case(501, alerts=(closed,)),
    ]
    live_args: tuple[str, ...] = ("execute", "action", "mock_integration", "Ping", "--prod", "--live-case")
    other_env: IntegrationInstanceInfo = IntegrationInstanceInfo(
        "33333333", "Other env", configured=True, environment="EnvB"
    )
    harness.client.prod_instances = [other_env, PROD_INSTANCE]

    targeted: Result = harness.invoke(
        *live_args, "--case-id", "500", "--alert-id", "grp-b", "--timeout", "60", "--yes", "--json"
    )
    assert targeted.exit_code == 0, targeted.stdout
    targeted_document: dict[str, Any] = _json(targeted)
    assert (targeted_document["engine"], targeted_document["environment"]) == ("live_case", "production")
    assert targeted_document["alert_ids"] == ["grp-b"]
    assert targeted_document["target_integration_id"] == PROD_ID
    (live_request,) = harness.client.called("execute_live_case_action")
    assert isinstance(live_request, LiveCaseActionRequest)
    assert (live_request.case_id, live_request.alert_group_identifier) == (500, "grp-b")
    assert live_request.instance_id == PROD_INSTANCE.identifier
    assert live_request.action.parameter_values == {"API Root": "https://remote"}
    assert live_request.timeout_seconds == 60
    assert live_request.action.timeout_seconds == 60

    first_open: Result = harness.invoke(*live_args, "--yes", "--json")
    assert first_open.exit_code == 0, first_open.stdout
    assert _json(first_open)["alert_ids"] == ["grp-a"]
    assert 500 in harness.client.called("get_case")

    no_open: Result = harness.invoke(*live_args, "--case-id", "501", "--yes", "--json")
    assert no_open.exit_code == 1
    assert _json(no_open)["error"]["code"] == "ALERT_NOT_FOUND"

    wrong_alert: Result = harness.invoke(*live_args, "--case-id", "500", "--alert-id", "grp-c", "--yes", "--json")
    assert wrong_alert.exit_code == 1
    assert "grp-a, grp-b" in _json(wrong_alert)["error"]["message"]

    harness.client.live_result = ActionExecutionResult(
        status="error", engine_status="FAULTED", error_message="Action finished with status FAULTED."
    )
    faulted: Result = harness.invoke(*live_args, "--case-id", "500", "--yes", "--json")
    assert faulted.exit_code == 1
    assert _json(faulted)["error"]["message"] == "Action finished with status FAULTED."
    assert len(harness.client.called("execute_live_case_action")) == 3


def test_root_app_cli_json_stdout_purity_across_0_1_2_3_with_update_warning(harness: _Harness) -> None:
    FakeUpdateChecker.outdated = True
    base: tuple[str, ...] = ("execute", "action", "mock_integration", "Ping", "-p", API_ROOT)

    success: Result = harness.invoke(*base, "--json")
    assert success.exit_code == 0, success.stdout
    assert tuple(_json(success)) == display.ACTION_RESULT_KEYS
    assert OUTDATED_VERSION_WARNING in success.stderr
    assert "Using the newest open test case 102" in success.stderr
    assert "WARNING" not in success.stdout

    harness.client.has_production = False
    harness.client.has_staging = False
    not_installed: Result = harness.invoke(*base, "--json")
    assert not_installed.exit_code == 1
    not_installed_document: dict[str, Any] = _json(not_installed)
    assert tuple(not_installed_document) == display.ERROR_KEYS
    assert not_installed_document["error"]["code"] == "INTEGRATION_NOT_FOUND"
    assert OUTDATED_VERSION_WARNING in not_installed.stderr

    harness.client.has_production = True
    harness.client.has_staging = True
    harness.client.execute_error = RuntimeError("socket closed")
    unexpected: Result = harness.invoke(*base, "--json")
    assert unexpected.exit_code == 1
    assert _json(unexpected)["error"] == {"code": "UNEXPECTED_ERROR", "message": "RuntimeError: socket closed"}

    usage: Result = harness.invoke(*base, "--alert-id", "grp-a", "--json")
    assert usage.exit_code == 2
    assert usage.stdout == ""
    assert "--alert-id" in usage.stderr

    bad_timeout: Result = harness.invoke(*base, "--timeout", "1201", "--json")
    assert (bad_timeout.exit_code, bad_timeout.stdout) == (2, "")

    live_without_prod: Result = harness.invoke(*base, "--live-case", "--json")
    assert live_without_prod.exit_code == 3
    blocked: dict[str, Any] = _json(live_without_prod)
    assert tuple(blocked) == display.ERROR_KEYS
    assert (blocked["status"], blocked["error"]["code"]) == ("blocked", "GUARDRAIL_BLOCKED")
    assert OUTDATED_VERSION_WARNING in live_without_prod.stderr


@pytest.mark.parametrize(
    "removed",
    [("--no-push",), ("--push",), ("--built",), ("--no-built",), ("--custom",), ("--src", ".")],
)
def test_deployment_flags_are_not_execute_options(harness: _Harness, removed: tuple[str, ...]) -> None:
    for command in (("ping", "mock_integration"), ("action", "mock_integration", "Ping", "-p", API_ROOT)):
        result: Result = harness.invoke("execute", *command, *removed, "--json")
        assert (result.exit_code, result.stdout) == (2, ""), result.output
        assert "No such option" in result.stderr
    assert harness.client.calls == []


def test_connect_client_uses_login_config_and_reports_not_logged_in(
    harness: _Harness,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    seen: list[object] = []
    config: dict[str, str] = {"auth_mode": "gcp"}

    def _login(loaded: object) -> FakeDevEnvClient:
        seen.append(loaded)
        return harness.client

    with monkeypatch.context() as patch:
        patch.setattr(common, "load_dev_env_config_or_raise", lambda: config)
        patch.setattr(common, "get_backend_api_or_raise", _login)
        assert REAL_CONNECT_CLIENT() is harness.client
    assert seen == [config]

    monkeypatch.setattr(common, "connect_client", REAL_CONNECT_CLIENT)
    monkeypatch.setattr(dev_env_utils, "CONFIG_PATH", tmp_path / "missing.json")
    result: Result = harness.invoke("execute", "ping", "mock_integration", "--json")
    assert result.exit_code == 1
    assert _json(result)["error"] == {
        "code": "NOT_LOGGED_IN",
        "message": "Not logged in. Please run 'mp login' first.",
    }


def test_execute_production_paths_confirm_then_target_the_production_copy(harness: _Harness) -> None:
    unconfirmed: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--prod", "--json"
    )
    assert unconfirmed.exit_code == 3
    assert _json(unconfirmed)["status"] == "blocked"
    assert harness.client.calls == []

    unconfirmed_ping: Result = harness.invoke("execute", "ping", "mock_integration", "--prod", "--json")
    assert unconfirmed_ping.exit_code == 3
    assert harness.client.calls == []

    action: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--prod", "-y", "--json"
    )
    assert action.exit_code == 0, action.stdout
    ((target_id, request),) = harness.client.called("execute_ide_action_test")
    assert target_id == PROD_ID
    assert request.is_staging is False
    assert request.instance_id == PROD_INSTANCE.identifier
    document: dict[str, Any] = _json(action)
    assert (document["environment"], document["target_integration_id"]) == ("production", PROD_ID)
    assert harness.client.called("resolve_staging_identifier") == []
    assert harness.client.called("list_deployed_actions") == [PROD_ID]

    ping: Result = harness.invoke("execute", "ping", "mock_integration", "--prod", "-y", "--json")
    assert ping.exit_code == 0, ping.stdout
    assert harness.client.called("execute_ping") == [(PROD_ID, PROD_INSTANCE.identifier)]

    harness.client.prod_instance_errors = [ApiRequestError("List failed with HTTP 500", status_code=500)]
    broken: Result = harness.invoke("execute", "ping", "mock_integration", "--prod", "-y", "--json")
    assert _json(broken)["error"]["code"] == "API_ERROR"
    harness.client.prod_instances = [dataclasses.replace(PROD_INSTANCE, configured=False)]
    unconfigured: Result = harness.invoke("execute", "ping", "mock_integration", "--prod", "-y", "--json")
    assert _json(unconfigured)["error"]["code"] == "INSTANCE_NOT_CONFIGURED"


def test_execute_action_rechecks_auto_selected_case_status_and_validates_list_cases_flags(
    harness: _Harness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    newest_closed: CaseSummary = CaseSummary(
        case_id=900, title="Closed", case_type="TEST", status="CLOSED", environment="Default Environment"
    )
    older_open: CaseSummary = CaseSummary(
        case_id=101, title="Open", case_type="TEST", status="OPENED", environment="Default Environment"
    )
    monkeypatch.setattr(harness.client, "list_cases", lambda **_kwargs: [newest_closed, older_open])
    result: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--json")
    assert result.exit_code == 0, result.stdout
    assert _json(result)["case_id"] == 101

    monkeypatch.setattr(harness.client, "list_cases", lambda **_kwargs: [newest_closed])
    none_open: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--json")
    assert none_open.exit_code == 1
    assert _json(none_open)["error"]["code"] == "CASE_NOT_FOUND"

    bad_timeout: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "--list-cases", "--timeout", "1500", "--json"
    )
    assert (bad_timeout.exit_code, bad_timeout.stdout) == (2, "")
    bad_alert: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "--list-cases", "--alert-id", "g", "--json"
    )
    assert (bad_alert.exit_code, bad_alert.stdout) == (2, "")


def test_execute_accepts_folder_style_and_display_names_and_logs_progress(harness: _Harness) -> None:
    action: Result = harness.invoke("execute", "action", "MockIntegration", "Ping", "-p", API_ROOT, "--json")
    ping: Result = harness.invoke("execute", "ping", "mock integration", "--json")

    assert (action.exit_code, ping.exit_code) == (0, 0), (action.stdout, ping.stdout)
    assert "Waiting for platform response" in action.stderr
    assert "Waiting for platform response" in ping.stderr


def test_staging_action_never_lists_production_instances(harness: _Harness) -> None:
    result: Result = harness.invoke("execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--json")

    assert result.exit_code == 0, result.stdout
    assert harness.client.called("get_integration_instances") == [STAGING_ID]


def test_execute_action_list_cases_needs_no_target_but_runs_require_one(harness: _Harness) -> None:
    bare: Result = harness.invoke("execute", "action", "--list-cases", "--json")
    assert bare.exit_code == 0, bare.stdout
    assert [c["case_id"] for c in _json(bare)["cases"]] == [102, 101]
    integration_only: Result = harness.invoke("execute", "action", "mock_integration", "--list-cases", "--json")
    assert integration_only.exit_code == 0, integration_only.stdout

    for args in (("mock_integration",), ()):
        missing: Result = harness.invoke("execute", "action", *args, "--json")
        assert (missing.exit_code, missing.stdout) == (2, "")
        assert "INTEGRATION and ACTION are required" in missing.stderr
    assert harness.client.called("execute_ide_action_test") == []
    assert harness.client.called("get_installed_integrations") == []


def test_staging_flag_overrides_production_in_run_config(harness: _Harness, tmp_path: Path) -> None:
    run_yaml: Path = tmp_path / "run.yaml"
    run_yaml.write_text("production: true\n", encoding="utf-8")

    from_yaml: Result = harness.invoke("execute", "ping", "mock_integration", "-f", str(run_yaml), "--json")
    assert from_yaml.exit_code == 3

    ping: Result = harness.invoke("execute", "ping", "mock_integration", "-f", str(run_yaml), "--staging", "--json")
    assert ping.exit_code == 0, ping.stdout
    assert _json(ping)["environment"] == "staging"
    action: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "-f", str(run_yaml), "--staging", "-p", API_ROOT, "--json"
    )
    assert action.exit_code == 0, action.stdout
    assert _json(action)["target_integration_id"] == STAGING_ID


def test_live_case_async_actions_default_to_ten_minute_polling(harness: _Harness) -> None:
    harness.client.deployed_actions = {
        "11": ActionPayload(display_name="Detonate", script="s", is_async=True),
        "12": ActionPayload(display_name="Ping", script="s"),
    }
    harness.client.cases = [make_case(500, alerts=(OPEN_ALERT,))]
    live: tuple[str, ...] = ("--prod", "--live-case", "--case-id", "500", "--yes", "--json")

    for action, extra, expected in (
        ("Detonate", (), 600),
        ("Detonate", ("--timeout", "60"), 60),
        ("Detonate", ("--timeout", "86400"), 86400),
        ("Ping", (), 180),
    ):
        result: Result = harness.invoke("execute", "action", "mock_integration", action, *live, *extra)
        assert result.exit_code == 0, result.stdout
        request: LiveCaseActionRequest = harness.client.called("execute_live_case_action")[-1]
        assert (request.timeout_seconds, request.action.timeout_seconds) == (expected, expected)

    too_long: Result = harness.invoke("execute", "action", "mock_integration", "Detonate", *live, "--timeout", "86401")
    assert (too_long.exit_code, too_long.stdout) == (2, "")


def test_long_ide_timeout_warns_about_the_gateway_deadline(harness: _Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(FakeDevEnvClient, "sync_http_deadline_seconds", 300)

    result: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--timeout", "900", "--json"
    )

    assert result.exit_code == 0, result.stdout
    ((_, request),) = harness.client.called("execute_ide_action_test")
    assert request.action.timeout_seconds == 900
    stderr: str = " ".join(result.stderr.split())
    assert "~300s synchronous HTTP deadline" in stderr
    assert "only extends past ~5 minutes for async actions" in stderr
    assert "--production" not in result.stdout


def test_long_live_case_timeout_warns_only_for_synchronous_actions(
    harness: _Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(FakeDevEnvClient, "sync_http_deadline_seconds", 300)
    harness.client.deployed_actions = {
        "11": ActionPayload(display_name="Detonate", script="s", is_async=True),
        "12": ActionPayload(display_name="Ping", script="s"),
    }
    harness.client.cases = [make_case(500, alerts=(OPEN_ALERT,))]
    live: tuple[str, ...] = ("--prod", "--live-case", "--case-id", "500", "--timeout", "900", "--yes")

    async_run: Result = harness.invoke("execute", "action", "mock_integration", "Detonate", *live, "--json")
    sync_run: Result = harness.invoke("execute", "action", "mock_integration", "Ping", *live, "--json")

    assert (async_run.exit_code, sync_run.exit_code) == (0, 0), (async_run.stdout, sync_run.stdout)
    sync_stderr: str = " ".join(sync_run.stderr.split())
    assert "gateway deadline" not in " ".join(async_run.stderr.split())
    assert "~300s Google Cloud HTTP gateway deadline" in sync_stderr
    assert "only async actions return early for polling" in sync_stderr


def test_ide_case_id_skips_case_alerts(harness: _Harness) -> None:
    result: Result = harness.invoke(
        "execute", "action", "mock_integration", "Ping", "-p", API_ROOT, "--case-id", "101", "--json"
    )

    assert result.exit_code == 0, result.stdout
    assert harness.client.called("get_case") == [101]
    assert harness.client.called("get_case_alerts") == []


def test_interrupts_and_network_failures_emit_one_clean_document(harness: _Harness) -> None:
    base: tuple[str, ...] = ("execute", "action", "mock_integration", "Ping", "-p", API_ROOT)
    harness.client.execute_error = KeyboardInterrupt()

    interrupted: Result = harness.invoke(*base, "--json")
    assert interrupted.exit_code == display.INTERRUPTED_EXIT_CODE == 130
    document: dict[str, Any] = _json(interrupted)
    assert (document["status"], document["error"]["code"]) == ("blocked", "INTERRUPTED")
    assert "Traceback" not in interrupted.stderr

    human: Result = harness.invoke(*base)
    assert human.exit_code == 130
    assert "Blocked [INTERRUPTED]: Interrupted by the user" in human.stderr
    assert "Traceback" not in human.output

    for error, code in (
        (requests.ConnectionError("name resolution failed"), "NETWORK_ERROR"),
        (requests.ReadTimeout("read timed out"), "API_TIMEOUT"),
        (requests.TooManyRedirects("loop"), "API_ERROR"),
        (ApiRequestError("Execute action test exceeded the HTTP response window", code="API_TIMEOUT"), "API_TIMEOUT"),
    ):
        harness.client.execute_error = error
        failed: Result = harness.invoke(*base, "--json")
        assert failed.exit_code == 1
        assert _json(failed)["error"]["code"] == code
