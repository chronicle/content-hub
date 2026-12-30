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

from ...actions import FindFirstAlert


def _make_mock_alert(
    mocker: MockerFixture,
    identifier: str,
    creation_time: int | None,
    detected_time: int | None = None,
) -> Any:
    alert = mocker.MagicMock()
    alert.identifier = identifier
    alert.creation_time = creation_time
    alert.detected_time = creation_time if detected_time is None else detected_time
    return alert


@set_metadata(
    integration_config={},
    parameters={},
)
def test_find_first_alert_alert_scope_success(
    mocker: MockerFixture,
) -> None:
    mock_siemplify = mocker.MagicMock()
    mock_siemplify.parameters = {}
    mocker.patch.object(FindFirstAlert, "SiemplifyAction", return_value=mock_siemplify)

    mock_case = mocker.MagicMock()
    mock_alert1 = _make_mock_alert(mocker, "alert1", creation_time=100)
    mock_alert2 = _make_mock_alert(mocker, "alert2", creation_time=200)

    mock_case.alerts = [mock_alert2, mock_alert1]
    mock_case.open_alerts = mock_case.alerts

    mock_siemplify.case = mock_case
    mock_siemplify.current_alert = mock_alert1

    mock_execution_scope = mocker.MagicMock()
    mock_execution_scope.value = 1  # ExecutionScope.Alert.value
    mock_siemplify.execution_scope = mock_execution_scope

    FindFirstAlert.main()

    mock_siemplify.end.assert_called_once()
    args, _ = mock_siemplify.end.call_args
    assert "This is the first alert." in args[0]
    assert args[1] == "alert1"
    assert args[2] == EXECUTION_STATE_COMPLETED


@set_metadata(
    integration_config={},
    parameters={},
)
def test_find_first_alert_alert_scope_not_first_alert(
    mocker: MockerFixture,
) -> None:
    mock_siemplify = mocker.MagicMock()
    mock_siemplify.parameters = {}
    mocker.patch.object(FindFirstAlert, "SiemplifyAction", return_value=mock_siemplify)

    mock_case = mocker.MagicMock()
    mock_alert1 = _make_mock_alert(mocker, "alert1", creation_time=100)
    mock_alert2 = _make_mock_alert(mocker, "alert2", creation_time=200)

    mock_case.alerts = [mock_alert2, mock_alert1]
    mock_case.open_alerts = [mock_alert2]

    mock_siemplify.case = mock_case
    mock_siemplify.current_alert = mock_alert2

    mock_execution_scope = mocker.MagicMock()
    mock_execution_scope.value = 1  # ExecutionScope.Alert.value
    mock_siemplify.execution_scope = mock_execution_scope

    FindFirstAlert.main()

    mock_siemplify.end.assert_called_once()
    args, _ = mock_siemplify.end.call_args
    assert "This is NOT the first alert." in args[0]
    assert args[1] == "false"
    assert args[2] == EXECUTION_STATE_COMPLETED


@set_metadata(
    integration_config={},
    parameters={},
)
def test_find_first_alert_case_scope_success(
    mocker: MockerFixture,
) -> None:
    mock_siemplify = mocker.MagicMock()
    mock_siemplify.parameters = {}
    mocker.patch.object(FindFirstAlert, "SiemplifyAction", return_value=mock_siemplify)

    mock_case = mocker.MagicMock()
    mock_alert1 = _make_mock_alert(mocker, "alert1", creation_time=100)
    mock_alert2 = _make_mock_alert(mocker, "alert2", creation_time=200)

    mock_case.alerts = [mock_alert2, mock_alert1]
    mock_case.open_alerts = mock_case.alerts

    mock_siemplify.case = mock_case
    mock_siemplify.current_alert = mock_alert1

    mock_execution_scope = mocker.MagicMock()
    mock_execution_scope.value = 2  # ExecutionScope.Case.value
    mock_siemplify.execution_scope = mock_execution_scope

    FindFirstAlert.main()

    mock_siemplify.end.assert_called_once()
    args, _ = mock_siemplify.end.call_args
    assert "First alert of the case is: alert1" in args[0]
    assert args[1] == "alert1"
    assert args[2] == EXECUTION_STATE_COMPLETED


@set_metadata(
    integration_config={},
    parameters={},
)
def test_find_first_alert_empty_alerts(
    mocker: MockerFixture,
) -> None:
    mock_siemplify = mocker.MagicMock()
    mock_siemplify.parameters = {}
    mocker.patch.object(FindFirstAlert, "SiemplifyAction", return_value=mock_siemplify)

    mock_case = mocker.MagicMock()
    mock_case.alerts = []
    mock_case.open_alerts = []

    mock_siemplify.case = mock_case

    mock_execution_scope = mocker.MagicMock()
    mock_execution_scope.value = 2  # ExecutionScope.Case.value
    mock_siemplify.execution_scope = mock_execution_scope

    FindFirstAlert.main()

    mock_siemplify.end.assert_called_once_with(
        "No alerts found in the case.",
        "false",
        EXECUTION_STATE_COMPLETED,
    )


@set_metadata(
    integration_config={},
    parameters={},
)
def test_find_first_alert_empty_open_alerts_fallback(
    mocker: MockerFixture,
) -> None:
    mock_siemplify = mocker.MagicMock()
    mock_siemplify.parameters = {}
    mocker.patch.object(FindFirstAlert, "SiemplifyAction", return_value=mock_siemplify)

    mock_case = mocker.MagicMock()
    mock_alert1 = _make_mock_alert(mocker, "alert1", creation_time=100)
    mock_alert2 = _make_mock_alert(mocker, "alert2", creation_time=200)

    mock_case.alerts = [mock_alert2, mock_alert1]
    mock_case.open_alerts = []

    mock_siemplify.case = mock_case
    mock_siemplify.current_alert = mock_alert1

    mock_execution_scope = mocker.MagicMock()
    mock_execution_scope.value = 2  # ExecutionScope.Case.value
    mock_siemplify.execution_scope = mock_execution_scope

    FindFirstAlert.main()

    mock_siemplify.end.assert_called_once()
    args, _ = mock_siemplify.end.call_args
    assert "First alert of the case is: alert1" in args[0]
    assert args[1] == "alert1"
    assert args[2] == EXECUTION_STATE_COMPLETED


@set_metadata(
    integration_config={},
    parameters={"Sort By": "Detection Time"},
)
def test_find_first_alert_sort_by_detection_time(
    mocker: MockerFixture,
) -> None:
    mock_siemplify = mocker.MagicMock()
    mock_siemplify.parameters = {"Sort By": "Detection Time"}
    mocker.patch.object(FindFirstAlert, "SiemplifyAction", return_value=mock_siemplify)

    mock_case = mocker.MagicMock()
    alert_created_first = _make_mock_alert(mocker, "alert_created_first", creation_time=100, detected_time=500)
    alert_detected_first = _make_mock_alert(mocker, "alert_detected_first", creation_time=200, detected_time=50)

    mock_case.alerts = [alert_created_first, alert_detected_first]
    mock_siemplify.case = mock_case
    mock_siemplify.current_alert = alert_detected_first

    mock_execution_scope = mocker.MagicMock()
    mock_execution_scope.value = 1  # ExecutionScope.Alert.value
    mock_siemplify.execution_scope = mock_execution_scope

    FindFirstAlert.main()

    mock_siemplify.end.assert_called_once()
    args, _ = mock_siemplify.end.call_args
    assert "Detected at: 50 (Created at: 200)" in args[0]
    assert "This is the first alert." in args[0]
    assert args[1] == "alert_detected_first"
    assert args[2] == EXECUTION_STATE_COMPLETED


@set_metadata(
    integration_config={},
    parameters={},
)
def test_find_first_alert_deterministic_tie_breaker_independent_of_order(
    mocker: MockerFixture,
) -> None:
    alert_a = _make_mock_alert(mocker, "alert_a", creation_time=100, detected_time=100)
    alert_b = _make_mock_alert(mocker, "alert_b", creation_time=100, detected_time=100)

    for ordering in ([alert_a, alert_b], [alert_b, alert_a]):
        mock_siemplify = mocker.MagicMock()
        mock_siemplify.parameters = {}
        mocker.patch.object(FindFirstAlert, "SiemplifyAction", return_value=mock_siemplify)

        mock_case = mocker.MagicMock()
        mock_case.alerts = list(ordering)
        mock_case.open_alerts = list(ordering)
        mock_siemplify.case = mock_case
        mock_siemplify.current_alert = alert_a

        mock_execution_scope = mocker.MagicMock()
        mock_execution_scope.value = 1  # ExecutionScope.Alert.value
        mock_siemplify.execution_scope = mock_execution_scope

        FindFirstAlert.main()

        args, _ = mock_siemplify.end.call_args
        assert args[1] == "alert_a"
        assert args[2] == EXECUTION_STATE_COMPLETED


@set_metadata(
    integration_config={},
    parameters={"Sort By": "Invalid Option"},
)
def test_find_first_alert_invalid_sort_by_fails(
    mocker: MockerFixture,
) -> None:
    mock_siemplify = mocker.MagicMock()
    mock_siemplify.parameters = {"Sort By": "Invalid Option"}
    mocker.patch.object(FindFirstAlert, "SiemplifyAction", return_value=mock_siemplify)

    FindFirstAlert.main()

    mock_siemplify.end.assert_called_once()
    args, _ = mock_siemplify.end.call_args
    assert "Invalid 'Sort By' value" in args[0]
    assert args[1] == "false"
    assert args[2] == EXECUTION_STATE_FAILED


@set_metadata(
    integration_config={},
    parameters={},
)
def test_find_first_alert_case_scope_skips_closed_first_alert(
    mocker: MockerFixture,
) -> None:
    """Case scope evaluates open alerts only, so a closed earlier alert is skipped."""
    mock_siemplify = mocker.MagicMock()
    mock_siemplify.parameters = {}
    mocker.patch.object(FindFirstAlert, "SiemplifyAction", return_value=mock_siemplify)

    mock_case = mocker.MagicMock()
    closed_older = _make_mock_alert(mocker, "closed_older", creation_time=100)
    open_newer = _make_mock_alert(mocker, "open_newer", creation_time=200)

    mock_case.alerts = [closed_older, open_newer]
    mock_case.open_alerts = [open_newer]
    mock_siemplify.case = mock_case

    mock_execution_scope = mocker.MagicMock()
    mock_execution_scope.value = 2  # ExecutionScope.Case.value
    mock_siemplify.execution_scope = mock_execution_scope

    FindFirstAlert.main()

    mock_siemplify.end.assert_called_once()
    args, _ = mock_siemplify.end.call_args
    assert "First alert of the case is: open_newer" in args[0]
    assert args[1] == "open_newer"
    assert args[2] == EXECUTION_STATE_COMPLETED


@set_metadata(
    integration_config={},
    parameters={"Sort By": "Detection Time"},
)
def test_find_first_alert_case_scope_sort_by_detection_time(
    mocker: MockerFixture,
) -> None:
    mock_siemplify = mocker.MagicMock()
    mock_siemplify.parameters = {"Sort By": "Detection Time"}
    mocker.patch.object(FindFirstAlert, "SiemplifyAction", return_value=mock_siemplify)

    mock_case = mocker.MagicMock()
    alert_created_first = _make_mock_alert(mocker, "alert_created_first", creation_time=100, detected_time=500)
    alert_detected_first = _make_mock_alert(mocker, "alert_detected_first", creation_time=200, detected_time=50)

    mock_case.alerts = [alert_created_first, alert_detected_first]
    mock_case.open_alerts = mock_case.alerts
    mock_siemplify.case = mock_case

    mock_execution_scope = mocker.MagicMock()
    mock_execution_scope.value = 2  # ExecutionScope.Case.value
    mock_siemplify.execution_scope = mock_execution_scope

    FindFirstAlert.main()

    mock_siemplify.end.assert_called_once()
    args, _ = mock_siemplify.end.call_args
    assert "First alert of the case is: alert_detected_first" in args[0]
    assert "Detected at: 50 (Created at: 200)" in args[0]
    assert args[1] == "alert_detected_first"
    assert args[2] == EXECUTION_STATE_COMPLETED
