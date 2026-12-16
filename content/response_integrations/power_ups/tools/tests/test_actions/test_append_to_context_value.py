# Copyright 2025 Google LLC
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

from __future__ import annotations

from typing import Any

from integration_testing.set_meta import set_metadata
from pytest_mock import MockerFixture
from soar_sdk.ScriptResult import (
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_FAILED,
)

from ...actions import AppendToContextValue


def _make_mock_siemplify(mocker: MockerFixture, params: dict[str, str]) -> Any:
    mock_siemplify = mocker.MagicMock()
    mock_siemplify.extract_action_param.side_effect = lambda param_name, **kwargs: params.get(
        param_name, kwargs.get("default_value")
    )
    mocker.patch.object(AppendToContextValue, "SiemplifyAction", return_value=mock_siemplify)
    return mock_siemplify


@set_metadata(integration_config={}, parameters={})
def test_append_to_context_value_creates_alert_value(
    mocker: MockerFixture,
) -> None:
    mock_siemplify = _make_mock_siemplify(mocker, {"Key": "k", "Value": "v1"})
    mock_siemplify.get_alert_context_property.return_value = None

    AppendToContextValue.main()

    mock_siemplify.set_alert_context_property.assert_called_once_with("k", "v1")
    args, _ = mock_siemplify.end.call_args
    assert args[1] == "v1"
    assert args[2] == EXECUTION_STATE_COMPLETED


@set_metadata(integration_config={}, parameters={})
def test_append_to_context_value_appends_to_existing_case_value(
    mocker: MockerFixture,
) -> None:
    mock_siemplify = _make_mock_siemplify(
        mocker,
        {"Scope": "Case", "Key": "k", "Value": "v2", "Delimiter": ";"},
    )
    mock_siemplify.get_case_context_property.return_value = "v1"

    AppendToContextValue.main()

    mock_siemplify.set_case_context_property.assert_called_once_with("k", "v1;v2")
    args, _ = mock_siemplify.end.call_args
    assert args[1] == "v1;v2"
    assert args[2] == EXECUTION_STATE_COMPLETED


@set_metadata(integration_config={}, parameters={})
def test_append_to_context_value_context_error_ends_as_failed(
    mocker: MockerFixture,
) -> None:
    """Alert scope in a case-level run is rejected by the platform; report it as failed."""
    mock_siemplify = _make_mock_siemplify(mocker, {"Key": "k", "Value": "v1"})
    mock_siemplify.get_alert_context_property.side_effect = Exception(
        "Cannot get alert context property in Case Playbook without specifying a valid alert_group_identifier."
    )

    AppendToContextValue.main()

    mock_siemplify.set_alert_context_property.assert_not_called()
    args, _ = mock_siemplify.end.call_args
    assert args[0].startswith("Error: Cannot get alert context property")
    assert args[1] is False
    assert args[2] == EXECUTION_STATE_FAILED
