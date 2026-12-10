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

from __future__ import annotations

import copy
import sys
from typing import TYPE_CHECKING

import pytest
import requests
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import GetCaseSla
from ..common import ALERT_1_CONTEXT

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput
    from TIPCommon.types import SingleJson

    from ..core.product import Tools
    from ..core.session import ToolsSession

SLA_EXPIRATION_MS = 1793087776558
CRITICAL_SLA_EXPIRATION_MS = 1793015776558
PAUSED_REMAINING_TIME_MS = 5643358
DEFAULT_PARAMS: dict[str, str] = {"DateTime Format": "%Y-%m-%d %H:%M:%S"}
NO_SLA_PAYLOAD: SingleJson = {
    "slaExpirationTime": -1,
    "criticalExpirationTime": -1,
    "expirationStatus": "NoSla",
    "remainingTimeSinceLastPause": -1,
}


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_one_platform_expands_sla_and_returns_formatted_timestamps(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    script_session: ToolsSession,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Sample Case",
        "priority": 60,
        "status": 1,
        "sla": {
            "expirationTime": SLA_EXPIRATION_MS,
            "criticalExpirationTime": CRITICAL_SLA_EXPIRATION_MS,
            "expirationStatus": "OpenSla",
            "remainingTimeSinceLastPause": -1,
        },
    })

    GetCaseSla.main()

    assert len(script_session.request_history) == 2
    case_request = script_session.request_history[0].request
    assert case_request.url.path.endswith("/cases/123")
    assert case_request.kwargs.get("params") == {"expand": "sla"}

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": SLA_EXPIRATION_MS,
        "SLA": "2026-10-27 07:56:16",
        "critical_SLA_unix": CRITICAL_SLA_EXPIRATION_MS,
        "critical_SLA": "2026-10-26 11:56:16",
        "expiration_status": "OpenSla",
        "remaining_time_since_last_pause_ms": None,
        "remaining_time_since_last_pause": None,
    }
    assert (
        action_output.results.output_message
        == "Stage SLA: 2026-10-27 07:56:16, Critical Stage SLA: 2026-10-26 11:56:16"
    )


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_active_sla_without_critical_sla_returns_none_for_critical_fields(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Case Without Critical SLA",
        "priority": 60,
        "status": 1,
        "sla": {
            "expirationTime": SLA_EXPIRATION_MS,
            "criticalExpirationTime": -1,
            "expirationStatus": "OpenSla",
            "remainingTimeSinceLastPause": -1,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": SLA_EXPIRATION_MS,
        "SLA": "2026-10-27 07:56:16",
        "critical_SLA_unix": None,
        "critical_SLA": None,
        "expiration_status": "OpenSla",
        "remaining_time_since_last_pause_ms": None,
        "remaining_time_since_last_pause": None,
    }
    assert action_output.results.output_message == "Stage SLA: 2026-10-27 07:56:16, Critical Stage SLA: None"


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_paused_one_platform_returns_paused_status_and_remaining_time(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Paused SLA Case",
        "priority": 60,
        "status": 1,
        "sla": {
            "expirationTime": -1,
            "criticalExpirationTime": -1,
            "expirationStatus": "Paused",
            "remainingTimeSinceLastPause": PAUSED_REMAINING_TIME_MS,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": None,
        "SLA": None,
        "critical_SLA_unix": None,
        "critical_SLA": None,
        "expiration_status": "Paused",
        "remaining_time_since_last_pause_ms": PAUSED_REMAINING_TIME_MS,
        "remaining_time_since_last_pause": "1:34:03",
    }
    assert (
        action_output.results.output_message == "SLA is paused for case 123. Remaining time since last pause: 1:34:03."
    )


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_paused_without_remaining_time_returns_paused_message(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Paused SLA Without Remaining Time",
        "priority": 60,
        "status": 1,
        "sla": {
            "expirationTime": -1,
            "criticalExpirationTime": -1,
            "expirationStatus": "Paused",
            "remainingTimeSinceLastPause": -1,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": None,
        "SLA": None,
        "critical_SLA_unix": None,
        "critical_SLA": None,
        "expiration_status": "Paused",
        "remaining_time_since_last_pause_ms": None,
        "remaining_time_since_last_pause": None,
    }
    assert action_output.results.output_message == "SLA is paused for case 123."


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_legacy_paused_with_numeric_status_returns_paused_json_result(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [arg for arg in sys.argv if arg != "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "name": "Legacy Paused SLA Case",
        "priority": 60,
        "status": 1,
        "sla": {
            "slaExpirationTime": None,
            "criticalExpirationTime": None,
            "expirationStatus": 4,
            "remainingTimeSinceLastPause": PAUSED_REMAINING_TIME_MS,
        },
        "stageSla": {
            "slaExpirationTime": None,
            "criticalExpirationTime": None,
            "expirationStatus": 2,
            "remainingTimeSinceLastPause": None,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": None,
        "SLA": None,
        "critical_SLA_unix": None,
        "critical_SLA": None,
        "expiration_status": "Paused",
        "remaining_time_since_last_pause_ms": PAUSED_REMAINING_TIME_MS,
        "remaining_time_since_last_pause": "1:34:03",
    }
    assert (
        action_output.results.output_message == "SLA is paused for case 123. Remaining time since last pause: 1:34:03."
    )


@set_metadata(
    integration_config={},
    parameters={"DateTime Format": "%Y/%m/%d %H:%M"},
    input_context=copy.deepcopy(ALERT_1_CONTEXT),
)
def test_get_case_sla_legacy_falls_back_to_stage_sla_when_case_sla_is_negative_one(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [arg for arg in sys.argv if arg != "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "name": "Legacy Stage SLA Case",
        "priority": 60,
        "status": 1,
        "sla": copy.deepcopy(NO_SLA_PAYLOAD),
        "stageSla": {
            "slaExpirationTime": SLA_EXPIRATION_MS,
            "criticalExpirationTime": CRITICAL_SLA_EXPIRATION_MS,
            "expirationStatus": "OpenSla",
            "remainingTimeSinceLastPause": -1,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": SLA_EXPIRATION_MS,
        "SLA": "2026/10/27 07:56",
        "critical_SLA_unix": CRITICAL_SLA_EXPIRATION_MS,
        "critical_SLA": "2026/10/26 11:56",
        "expiration_status": "OpenSla",
        "remaining_time_since_last_pause_ms": None,
        "remaining_time_since_last_pause": None,
    }


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_no_sla_configured_completes_with_false_result(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Case Without SLA",
        "priority": 40,
        "status": 1,
        "sla": copy.deepcopy(NO_SLA_PAYLOAD),
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is False
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": None,
        "SLA": None,
        "critical_SLA_unix": None,
        "critical_SLA": None,
        "expiration_status": "NoSla",
        "remaining_time_since_last_pause_ms": None,
        "remaining_time_since_last_pause": None,
    }
    assert action_output.results.output_message == "SLA was not set for case 123."


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_legacy_no_sla_normalizes_status_and_returns_json_result(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [arg for arg in sys.argv if arg != "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "name": "Legacy Case Without SLA",
        "priority": 40,
        "status": 1,
        "sla": {
            "slaExpirationTime": None,
            "criticalExpirationTime": None,
            "expirationStatus": 2,
            "remainingTimeSinceLastPause": None,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is False
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": None,
        "SLA": None,
        "critical_SLA_unix": None,
        "critical_SLA": None,
        "expiration_status": "NoSla",
        "remaining_time_since_last_pause_ms": None,
        "remaining_time_since_last_pause": None,
    }
    assert action_output.results.output_message == "SLA was not set for case 123."


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_api_error_fails_with_standard_error_message(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    tools.case_details_error = requests.HTTPError("500 Server Error")

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert action_output.results.result_value is False
    assert 'Error executing action "Get Case SLA". Reason: 500 Server Error' in action_output.results.output_message


@pytest.mark.parametrize(
    ("is_one_platform", "expiration_key", "expiration_status"),
    [
        (True, "expirationTime", "Paused"),
        (False, "slaExpirationTime", 4),
    ],
)
@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_paused_with_populated_expiration_time_returns_paused_state(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
    *,
    is_one_platform: bool,
    expiration_key: str,
    expiration_status: str | int,
) -> None:
    if is_one_platform:
        monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    else:
        monkeypatch.setattr(sys, "argv", [arg for arg in sys.argv if arg != "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Paused SLA With Pre-Pause Expiration",
        "name": "Paused SLA With Pre-Pause Expiration",
        "priority": 60,
        "status": 1,
        "sla": {
            expiration_key: SLA_EXPIRATION_MS,
            "criticalExpirationTime": CRITICAL_SLA_EXPIRATION_MS,
            "expirationStatus": expiration_status,
            "remainingTimeSinceLastPause": PAUSED_REMAINING_TIME_MS,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": None,
        "SLA": None,
        "critical_SLA_unix": None,
        "critical_SLA": None,
        "expiration_status": "Paused",
        "remaining_time_since_last_pause_ms": PAUSED_REMAINING_TIME_MS,
        "remaining_time_since_last_pause": "1:34:03",
    }
    assert (
        action_output.results.output_message == "SLA is paused for case 123. Remaining time since last pause: 1:34:03."
    )


@pytest.mark.parametrize(
    ("remaining_time_ms", "expected_ms", "expected_formatted", "expected_message"),
    [
        (0, 0, "0:00:00", "SLA is paused for case 123. Remaining time since last pause: 0:00:00."),
        (-1, None, None, "SLA is paused for case 123."),
        (None, None, None, "SLA is paused for case 123."),
    ],
)
@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_legacy_numeric_paused_handles_zero_negative_and_none_remaining_time(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
    remaining_time_ms: int | None,
    expected_ms: int | None,
    expected_formatted: str | None,
    expected_message: str,
) -> None:
    monkeypatch.setattr(sys, "argv", [arg for arg in sys.argv if arg != "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "name": "Legacy Numeric Paused SLA",
        "priority": 60,
        "status": 1,
        "sla": {
            "slaExpirationTime": None,
            "criticalExpirationTime": None,
            "expirationStatus": 4,
            "remainingTimeSinceLastPause": remaining_time_ms,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": None,
        "SLA": None,
        "critical_SLA_unix": None,
        "critical_SLA": None,
        "expiration_status": "Paused",
        "remaining_time_since_last_pause_ms": expected_ms,
        "remaining_time_since_last_pause": expected_formatted,
    }
    assert action_output.results.output_message == expected_message


@pytest.mark.parametrize(
    ("is_one_platform", "expiration_key", "breached_status"),
    [
        (True, "expirationTime", "PASSED_DUE"),
        (True, "expirationTime", "PassedDue"),
        (False, "slaExpirationTime", 0),
    ],
)
@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_breached_with_leftover_remaining_time_is_not_treated_as_paused(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
    *,
    is_one_platform: bool,
    expiration_key: str,
    breached_status: str | int,
) -> None:
    if is_one_platform:
        monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    else:
        monkeypatch.setattr(sys, "argv", [arg for arg in sys.argv if arg != "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Breached SLA Case",
        "name": "Breached SLA Case",
        "priority": 60,
        "status": 1,
        "sla": {
            expiration_key: SLA_EXPIRATION_MS,
            "criticalExpirationTime": CRITICAL_SLA_EXPIRATION_MS,
            "expirationStatus": breached_status,
            "remainingTimeSinceLastPause": PAUSED_REMAINING_TIME_MS,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result == {
        "SLA_unix": SLA_EXPIRATION_MS,
        "SLA": "2026-10-27 07:56:16",
        "critical_SLA_unix": CRITICAL_SLA_EXPIRATION_MS,
        "critical_SLA": "2026-10-26 11:56:16",
        "expiration_status": breached_status,
        "remaining_time_since_last_pause_ms": PAUSED_REMAINING_TIME_MS,
        "remaining_time_since_last_pause": "1:34:03",
    }
    assert (
        action_output.results.output_message
        == "Stage SLA: 2026-10-27 07:56:16, Critical Stage SLA: 2026-10-26 11:56:16"
    )


@pytest.mark.parametrize(
    ("is_one_platform", "breached_status"),
    [
        (True, "PASSED_DUE"),
        (True, "PassedDue"),
        (False, 0),
    ],
)
@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_breached_without_expiration_and_leftover_remaining_time_is_not_paused(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
    *,
    is_one_platform: bool,
    breached_status: str | int,
) -> None:
    if is_one_platform:
        monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    else:
        monkeypatch.setattr(sys, "argv", [arg for arg in sys.argv if arg != "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Breached SLA Without Expiration",
        "name": "Breached SLA Without Expiration",
        "priority": 60,
        "status": 1,
        "sla": {
            "expirationTime": -1,
            "slaExpirationTime": None,
            "criticalExpirationTime": -1,
            "expirationStatus": breached_status,
            "remainingTimeSinceLastPause": PAUSED_REMAINING_TIME_MS,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is False
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result["expiration_status"] == "NoSla"
    assert action_output.results.output_message == "SLA was not set for case 123."


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_resumed_active_with_leftover_remaining_time_returns_active_sla(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Resumed Active SLA",
        "priority": 60,
        "status": 1,
        "sla": {
            "expirationTime": SLA_EXPIRATION_MS,
            "criticalExpirationTime": CRITICAL_SLA_EXPIRATION_MS,
            "expirationStatus": "OpenSla",
            "remainingTimeSinceLastPause": PAUSED_REMAINING_TIME_MS,
        },
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result["SLA_unix"] == SLA_EXPIRATION_MS
    assert action_output.results.json_output.json_result["expiration_status"] == "OpenSla"


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_null_sla_payload_returns_execution_state_failed(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Null SLA Case",
        "priority": 60,
        "status": 1,
        "sla": None,
    })

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert action_output.results.result_value is False
    assert 'Error executing action "Get Case SLA". Reason:' in action_output.results.output_message


@set_metadata(integration_config={}, parameters=dict(DEFAULT_PARAMS), input_context=copy.deepcopy(ALERT_1_CONTEXT))
def test_get_case_sla_conversion_bare_exception_returns_execution_state_failed(
    monkeypatch: pytest.MonkeyPatch,
    tools: Tools,
    action_output: MockActionOutput,
) -> None:
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--onePlatformSupport"])
    tools.set_case_metadata({
        "id": 123,
        "displayName": "Invalid Timestamp Case",
        "priority": 60,
        "status": 1,
        "sla": {
            "expirationTime": SLA_EXPIRATION_MS,
            "criticalExpirationTime": CRITICAL_SLA_EXPIRATION_MS,
            "expirationStatus": "OpenSla",
            "remainingTimeSinceLastPause": -1,
        },
    })

    def _raise_conversion_error(_timestamp: int) -> object:
        msg = "timestamp conversion failed"
        raise Exception(msg)

    monkeypatch.setattr(GetCaseSla, "convert_unixtime_to_datetime", _raise_conversion_error)

    GetCaseSla.main()

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert action_output.results.result_value is False
    assert (
        'Error executing action "Get Case SLA". Reason: timestamp conversion failed'
        in action_output.results.output_message
    )
