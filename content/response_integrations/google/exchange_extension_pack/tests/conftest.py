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

"""Pytest fixtures for Exchange Extension Pack unit and black-box action tests."""

from __future__ import annotations

import dataclasses
import json
from typing import TYPE_CHECKING
from unittest.mock import MagicMock

import pytest
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED

from exchange_extension_pack.core.constants import RESULT_FILE_NAME
from exchange_extension_pack.tests.common import CONFIG

if TYPE_CHECKING:
    import pathlib

_ACTION_MODULE_PREFIX = "exchange_extension_pack.actions"

_MAIL_FLOW_ACTIONS = (
    "AddDomainsToExchangeSiemplifyMailFlowRules",
    "RemoveDomainsFromExchangeSiemplifyMailFlowRules",
    "AddSendersToExchangeSiemplifyMailFlowRule",
    "RemoveSendersFromExchangeSiemplifyMailFlowRules",
)

ParamValue = str | bool | int | float | None
JsonPayload = list[object] | dict[str, object]


@dataclasses.dataclass(unsafe_hash=True, slots=True)
class MockSiemplifyEntity:
    """Minimal Siemplify entity stub for black-box action tests."""

    identifier: str
    entity_type: str


@dataclasses.dataclass(slots=True)
class ActionOutput:
    """Captures output arguments passed to ``SiemplifyAction.end``."""

    output_message: str | None = None
    result_value: bool | str | None = None
    status: int | None = None

    def set_output(
        self,
        output_message: str,
        result_value: bool | str,
        status: int = EXECUTION_STATE_COMPLETED,
    ) -> None:
        """Records the terminal action output.

        Args:
            output_message: Final human-readable status message.
            result_value: Action result payload or boolean success indicator.
            status: SOAR execution state constant.
        """
        self.output_message = output_message
        self.result_value = result_value
        self.status = status


@dataclasses.dataclass(slots=True)
class ActionJsonResults:
    """Captures JSON payloads passed to ``siemplify.result.add_result_json``."""

    payload: JsonPayload | None = None

    def set_payload(self, data: JsonPayload) -> None:
        """Records the JSON result payload.

        Args:
            data: JSON-serializable action result structure.
        """
        self.payload = data


class MockPowerShellBoundary:
    """Simulates the external PowerShell subprocess boundary without mocking internal logic."""

    def __init__(self, workdir: pathlib.Path) -> None:
        """Initializes boundary state with an isolated working directory.

        Args:
            workdir: Temporary working directory for synthetic PowerShell output files.
        """
        self.workdir = workdir
        self.rules_response: list[dict[str, object]] = []
        self.executed_commands: list[str] = []

    def popen(self, cmd: list[str], **_kwargs: object) -> MagicMock:
        """Handles ``subprocess.Popen`` calls made by ``ExchangeExtensionPackManager``.

        Args:
            cmd: Command argument vector passed to ``subprocess.Popen``.
            **_kwargs: Additional keyword arguments forwarded by the caller.

        Returns:
            A mock process whose ``communicate()`` returns empty stdout and stderr.
        """
        command_str = cmd[-1] if cmd else ""
        self.executed_commands.append(command_str)

        if "Get-TransportRule" in command_str:
            result_path = self.workdir / RESULT_FILE_NAME
            result_path.write_text(json.dumps(self.rules_response), encoding="utf-8")

        process = MagicMock()
        process.communicate.return_value = ("", "")
        return process


def _coerce_param(value: object, input_type: object) -> object:
    """Coerces parameter values using the requested ``input_type``.

    Args:
        value: Raw parameter value from the test parameter dictionary.
        input_type: Target Python type passed to ``extract_*_param`` (if any).

    Returns:
        The coerced value when conversion applies, otherwise ``value`` unchanged.
    """
    if not isinstance(input_type, type) or value is None:
        return value
    if input_type is bool:
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() == "true"
    try:
        return input_type(value)
    except (ValueError, TypeError):
        return value


@pytest.fixture
def action_output() -> ActionOutput:
    """Returns a fresh ``ActionOutput`` container for a test case."""
    return ActionOutput()


@pytest.fixture
def action_json_results() -> ActionJsonResults:
    """Returns a fresh ``ActionJsonResults`` container for a test case."""
    return ActionJsonResults()


@pytest.fixture
def action_params() -> dict[str, ParamValue]:
    """Returns a mutable action-parameter mapping for a test case."""
    return {}


@pytest.fixture
def integration_config() -> dict[str, ParamValue]:
    """Returns default on-prem integration configuration values."""
    return {
        **CONFIG,
        "Exchange On-Prem Server Address": "exchange.example.com",
        "Domain": "example.com",
        "User name": "test_user",
        "Password": "test_password",
        "Is Exchange On-Prem?": True,
        "Is Office365 (Exchange Online)?": False,
    }


@pytest.fixture
def powershell_boundary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> MockPowerShellBoundary:
    """Patches the external PowerShell ``subprocess.Popen`` boundary and isolates CWD."""
    monkeypatch.chdir(tmp_path)
    boundary = MockPowerShellBoundary(workdir=tmp_path)
    monkeypatch.setattr(
        "exchange_extension_pack.core.ExchangeExtensionPackManager.subprocess.Popen",
        boundary.popen,
    )
    return boundary


@pytest.fixture
def mock_siemplify(
    monkeypatch: pytest.MonkeyPatch,
    action_output: ActionOutput,
    action_json_results: ActionJsonResults,
    action_params: dict[str, ParamValue],
    integration_config: dict[str, ParamValue],
) -> MagicMock:
    """Patches ``SiemplifyAction`` and parameter extractors for mail-flow rule actions."""
    mock_api = MagicMock()
    mock_api.LOGGER = MagicMock()
    mock_api.target_entities = []
    mock_api.parameters = action_params
    mock_api.end.side_effect = action_output.set_output
    mock_api.result = MagicMock()
    mock_api.result.add_result_json.side_effect = action_json_results.set_payload

    def mock_extract_action_param(*args: object, **kwargs: object) -> object:
        raw_name = kwargs.get("param_name") or (args[1] if len(args) > 1 else None)
        name = raw_name if isinstance(raw_name, str) else ""
        default = kwargs.get("default_value")
        input_type = kwargs.get("input_type")
        value = action_params.get(name, default)
        return _coerce_param(value, input_type)

    def mock_extract_config_param(*args: object, **kwargs: object) -> object:
        raw_name = kwargs.get("param_name") or (args[2] if len(args) > 2 else None)
        name = raw_name if isinstance(raw_name, str) else ""
        default = kwargs.get("default_value")
        input_type = kwargs.get("input_type")
        value = integration_config.get(name, default)
        return _coerce_param(value, input_type)

    for action_name in _MAIL_FLOW_ACTIONS:
        action_module = f"{_ACTION_MODULE_PREFIX}.{action_name}"
        monkeypatch.setattr(f"{action_module}.SiemplifyAction", lambda: mock_api)
        monkeypatch.setattr(
            f"{action_module}.extract_action_param",
            mock_extract_action_param,
        )
        monkeypatch.setattr(
            f"{action_module}.extract_configuration_param",
            mock_extract_config_param,
        )

    return mock_api
