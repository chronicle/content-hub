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

"""CLI and flow tests for `mp execute inspect`."""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING, Any

from typer.testing import CliRunner

from mp.dev_env.models import ActionPayload, RemoteActionParamDef
from mp.execute import display
from mp.execute.flow import common as execute_common
from mp.execute.typer_app import execute_app

from .fake_client import PROD_ID, PROD_INSTANCE, STAGING_ID, STAGING_INSTANCE, FakeDevEnvClient

if TYPE_CHECKING:
    import pytest
    from typer.testing import Result


def _client_with_actions() -> FakeDevEnvClient:
    return FakeDevEnvClient(
        deployed_actions={
            "Scan IP": ActionPayload(
                display_name="Scan IP",
                script="print('ok')",
                script_result_name="is_success",
                is_async=True,
                parameters=(
                    RemoteActionParamDef(
                        name="IP Address",
                        param_type="STRING",
                        mandatory=True,
                        default_value="",
                        description="Target IP",
                    ),
                    RemoteActionParamDef(
                        name="Mode",
                        param_type="DDL",
                        mandatory=True,
                        default_value="Fast",
                        optional_values=("Fast", "Deep"),
                    ),
                    RemoteActionParamDef(
                        name="Check DNS",
                        param_type="BOOLEAN",
                        mandatory=False,
                        default_value="true",
                    ),
                ),
            ),
            "Ping": ActionPayload(display_name="Ping", script="print('pong')"),
        }
    )


def _invoke(monkeypatch: pytest.MonkeyPatch, client: FakeDevEnvClient, *args: str) -> Result:
    monkeypatch.setattr(execute_common, "connect_client", lambda: client)
    monkeypatch.setattr(sys, "argv", ["mp", "execute", *args])
    return CliRunner().invoke(execute_app, list(args))


def test_inspect_integration_lists_instances_and_actions_in_staging_and_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client: FakeDevEnvClient = _client_with_actions()

    staging_res: Result = _invoke(monkeypatch, client, "inspect", PROD_ID, "--json")
    assert staging_res.exit_code == 0, staging_res.output
    staging_doc: dict[str, Any] = json.loads(staging_res.stdout)
    assert set(staging_doc) == set(display.INSPECT_RESULT_KEYS)
    assert staging_doc["status"] == "success"
    assert staging_doc["command"] == display.COMMAND_INSPECT
    assert staging_doc["environment"] == "staging"
    assert staging_doc["integration"] == PROD_ID
    assert staging_doc["target_integration_id"] == STAGING_ID
    assert staging_doc["action"] is None
    assert [i["identifier"] for i in staging_doc["instances"]] == [STAGING_INSTANCE.identifier]
    assert {a["display_name"] for a in staging_doc["actions"]} == {"Scan IP", "Ping"}

    # --production is read-only and requires no -y confirmation even under --json.
    prod_res: Result = _invoke(monkeypatch, client, "inspect", PROD_ID, "--production", "--json")
    assert prod_res.exit_code == 0, prod_res.output
    prod_doc: dict[str, Any] = json.loads(prod_res.stdout)
    assert prod_doc["environment"] == "production"
    assert prod_doc["target_integration_id"] == PROD_ID
    assert [i["identifier"] for i in prod_doc["instances"]] == [PROD_INSTANCE.identifier]


def test_inspect_single_action_returns_parameter_schema_and_human_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client: FakeDevEnvClient = _client_with_actions()

    res: Result = _invoke(monkeypatch, client, "inspect", PROD_ID, "scan_ip", "--json")
    assert res.exit_code == 0, res.output
    doc: dict[str, Any] = json.loads(res.stdout)
    assert doc["actions"] is None
    assert doc["action"]["display_name"] == "Scan IP"
    assert doc["action"]["is_async"] is True
    assert doc["action"]["script_result_name"] == "is_success"
    params: list[dict[str, Any]] = doc["action"]["parameters"]
    assert [p["name"] for p in params] == ["IP Address", "Mode", "Check DNS"]
    assert params[1]["param_type"] == "DDL"
    assert params[1]["optional_values"] == ["Fast", "Deep"]
    assert params[2]["default_value"] == "true"

    human: Result = _invoke(monkeypatch, client, "inspect", PROD_ID, "Scan IP")
    assert human.exit_code == 0, human.output
    assert "Integration mock_integration (staging)" in human.output
    assert "action: Scan IP (async=True, result=is_success)" in human.output
    assert "Mode (DDL, mandatory, default='Fast', options=['Fast', 'Deep'])" in human.output
    assert "Check DNS (BOOLEAN, default='true')" in human.output


def test_inspect_errors_on_missing_staging_copy_or_unknown_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client: FakeDevEnvClient = _client_with_actions()
    bad_action: Result = _invoke(monkeypatch, client, "inspect", PROD_ID, "DoesNotExist", "--json")
    assert bad_action.exit_code == 1
    assert json.loads(bad_action.stdout)["error"]["code"] == "ACTION_NOT_FOUND"

    no_staging_client: FakeDevEnvClient = _client_with_actions()
    no_staging_client.has_staging = False
    no_staging: Result = _invoke(monkeypatch, no_staging_client, "inspect", PROD_ID, "--json")
    assert no_staging.exit_code == 1
    assert json.loads(no_staging.stdout)["error"]["code"] == "STAGING_NOT_FOUND"

    missing_integration: Result = _invoke(monkeypatch, FakeDevEnvClient(), "inspect", "NoSuchIntegration", "--json")
    assert missing_integration.exit_code == 1
    assert json.loads(missing_integration.stdout)["error"]["code"] == "INTEGRATION_NOT_FOUND"
