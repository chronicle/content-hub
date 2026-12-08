# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "_case file")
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

import copy
from typing import TYPE_CHECKING

import pytest
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action.data_models import ExecutionState

from ...actions import ChangeCaseName
from ..common import (
    ALERT_SCOPE_NAME,
    ALERTS_CASE_SCOPE_KEY,
    CASE_METADATA_KEY,
    CASE_SCOPE_NAME,
    CHANGE_CASE_ALERT_FIRST_ALERT_CONTEXT,
    CHANGE_CASE_ALERT_FIRST_ALERT_PARAMS,
    CHANGE_CASE_ALERT_NOT_FIRST_ALERT_CONTEXT,
    CHANGE_CASE_CASE_SCOPE_CONTEXT,
    CHANGE_CASE_CASE_SCOPE_PARAMS,
    ORIGINAL_TITLE,
)
from ..core.product import Tools
from ..core.session import ToolsSession

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters=CHANGE_CASE_ALERT_FIRST_ALERT_PARAMS,
    input_context=CHANGE_CASE_ALERT_FIRST_ALERT_CONTEXT,
)
def test_change_case_name_alert_scope_first_alert(
    tools: Tools,
    script_session: ToolsSession,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    """Test ChangeCaseName in Alert scope when current alert is the first alert."""
    tools.set_case_metadata(load_mock_data[CASE_METADATA_KEY])
    tools.set_alerts_full_details(load_mock_data[ALERTS_CASE_SCOPE_KEY])

    ChangeCaseName.main()

    assert len(script_session.request_history) == 3
    assert tools.case_title == ALERT_SCOPE_NAME
    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value == "true"


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters=CHANGE_CASE_ALERT_FIRST_ALERT_PARAMS,
    input_context=CHANGE_CASE_ALERT_NOT_FIRST_ALERT_CONTEXT,
)
def test_change_case_name_alert_scope_not_first_alert(
    tools: Tools,
    script_session: ToolsSession,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    """Test ChangeCaseName in Alert scope when current alert is not the first alert."""
    tools.set_case_metadata(load_mock_data[CASE_METADATA_KEY])
    tools.set_alerts_full_details(load_mock_data[ALERTS_CASE_SCOPE_KEY])

    ChangeCaseName.main()

    assert len(script_session.request_history) == 2
    assert tools.case_title == ORIGINAL_TITLE
    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value == "true"


@pytest.mark.execution_scope("Case")
@set_metadata(
    parameters=CHANGE_CASE_CASE_SCOPE_PARAMS,
    input_context=CHANGE_CASE_CASE_SCOPE_CONTEXT,
)
def test_change_case_name_case_scope_unconditional(
    tools: Tools,
    script_session: ToolsSession,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    """Test ChangeCaseName in Case scope renames case unconditionally."""
    tools.set_case_metadata(load_mock_data[CASE_METADATA_KEY])
    tools.set_alerts_full_details(load_mock_data[ALERTS_CASE_SCOPE_KEY])

    ChangeCaseName.main()

    assert len(script_session.request_history) == 1
    assert tools.case_title == CASE_SCOPE_NAME
    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters={
        "New Name": ALERT_SCOPE_NAME,
        "Only If First Alert": "true",
    },
    input_context={"case_id": "123", "alert_id": "alert_1"},
)
def test_change_case_name_defaults_to_creation_time_over_earlier_detection_time(
    tools: Tools,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    alerts = copy.deepcopy(load_mock_data[ALERTS_CASE_SCOPE_KEY])
    alerts[0]["creation_time"] = 100
    alerts[0]["detected_time"] = 500
    alerts[1]["creation_time"] = 200
    alerts[1]["detected_time"] = 50

    tools.set_case_metadata(load_mock_data[CASE_METADATA_KEY])
    tools.set_alerts_full_details(alerts)

    ChangeCaseName.main()

    assert tools.case_title == ALERT_SCOPE_NAME
    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters={
        "New Name": ALERT_SCOPE_NAME,
        "Only If First Alert": "true",
        "Sort By": "Detection Time",
    },
    input_context={"case_id": "123", "alert_id": "alert_2"},
)
def test_change_case_name_sort_by_detection_time_renames_on_earliest_detected(
    tools: Tools,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    alerts = copy.deepcopy(load_mock_data[ALERTS_CASE_SCOPE_KEY])
    alerts[0]["creation_time"] = 100
    alerts[0]["detected_time"] = 500
    alerts[1]["creation_time"] = 200
    alerts[1]["detected_time"] = 50

    tools.set_case_metadata(load_mock_data[CASE_METADATA_KEY])
    tools.set_alerts_full_details(alerts)

    ChangeCaseName.main()

    assert tools.case_title == ALERT_SCOPE_NAME
    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters={
        "New Name": ALERT_SCOPE_NAME,
        "Only If First Alert": "true",
    },
    input_context={
        "case_id": "123",
        "alert_id": "alert_2",
        "open_alert_identifiers": ["alert_2"],
    },
)
def test_change_case_name_evaluates_all_case_alerts_when_first_alert_is_closed(
    tools: Tools,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    tools.set_case_metadata(load_mock_data[CASE_METADATA_KEY])
    tools.set_alerts_full_details(load_mock_data[ALERTS_CASE_SCOPE_KEY])

    ChangeCaseName.main()

    assert tools.case_title == ORIGINAL_TITLE
    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert "not first alert" in action_output.results.output_message


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters={
        "New Name": ALERT_SCOPE_NAME,
        "Only If First Alert": "true",
    },
    input_context={"case_id": "123", "alert_id": "alert_1"},
)
def test_change_case_name_deterministic_tie_breaker_on_equal_timestamps(
    tools: Tools,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    alerts = copy.deepcopy(load_mock_data[ALERTS_CASE_SCOPE_KEY])
    for alert in alerts:
        alert["creation_time"] = 100
        alert["detected_time"] = 100
    # Put alert_2 before alert_1 in payload; alert_1 should still win by identifier tie-breaker
    alerts.reverse()

    tools.set_case_metadata(load_mock_data[CASE_METADATA_KEY])
    tools.set_alerts_full_details(alerts)

    ChangeCaseName.main()

    assert tools.case_title == ALERT_SCOPE_NAME
    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters={
        "New Name": ALERT_SCOPE_NAME,
        "Only If First Alert": "true",
        "Sort By": "Invalid Sort",
    },
    input_context={"case_id": "123", "alert_id": "alert_1"},
)
def test_change_case_name_invalid_sort_by_fails(
    tools: Tools,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    tools.set_case_metadata(load_mock_data[CASE_METADATA_KEY])
    tools.set_alerts_full_details(load_mock_data[ALERTS_CASE_SCOPE_KEY])

    ChangeCaseName.main()

    assert tools.case_title == ORIGINAL_TITLE
    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert action_output.results.result_value == "false"
    assert "Invalid 'Sort By' value" in action_output.results.output_message


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters={
        "New Name": ALERT_SCOPE_NAME,
        "Only If First Alert": "true",
    },
    input_context={"case_id": "123", "alert_id": "alert_1"},
)
def test_change_case_name_empty_alerts_does_not_rename(
    tools: Tools,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    tools.set_case_metadata(load_mock_data[CASE_METADATA_KEY])
    tools.set_alerts_full_details([])

    ChangeCaseName.main()

    assert tools.case_title == ORIGINAL_TITLE
    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert "not first alert" in action_output.results.output_message
