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
import unittest.mock
from typing import TYPE_CHECKING

import pytest
import requests
from integration_testing.common import create_entity
from integration_testing.set_meta import set_metadata
from soar_sdk.SiemplifyAction import SiemplifyAction
from TIPCommon.base.action import EntityTypesEnum, ExecutionState

from microsoft_defender_atp.actions import CreateUnisolateMachineTask

# The action scripts import the manager from the core package; patch that module.
from microsoft_defender_atp.core import MicrosoftDefenderATPManager as manager_module
from microsoft_defender_atp.tests import common

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput
    from TIPCommon.types import SingleJson

    from microsoft_defender_atp.tests.core.product import MicrosoftDefenderATP
    from microsoft_defender_atp.tests.core.session import MicrosoftDefenderATPSession

HOSTNAME_ENTITY = create_entity(
    identifier=common.MOCK_DATA["machine_data"]["computerDnsName"],
    type_=EntityTypesEnum.HOST_NAME,
)
IP_ENTITY = create_entity(
    identifier=common.MOCK_DATA["machine_data_ip"]["lastIpAddress"],
    type_=EntityTypesEnum.ADDRESS,
)
NOT_FOUND_ENTITY = create_entity(
    identifier="notfound.example.com",
    type_=EntityTypesEnum.HOST_NAME,
)

DEFAULT_PARAMS = {
    "Comment": "Unisolating after investigation",
}
MACHINE_ID: str = common.MOCK_DATA["machine_data"]["id"]
MACHINE_IP_ID: str = common.MOCK_DATA["machine_data_ip"]["id"]
UNKNOWN_MACHINE_ID: str = "0" * 40


def _unisolate_tasks(product: MicrosoftDefenderATP) -> list[SingleJson]:
    """Return the Unisolate tasks stored in the mock product."""
    return [task for task in product.get_all_tasks() if task["type"] == "Unisolate"]


@set_metadata(
    integration_config=common.CONFIG,
    parameters=DEFAULT_PARAMS,
    entities=[HOSTNAME_ENTITY, IP_ENTITY],
)
def test_create_unisolate_machine_task_success(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
) -> None:
    """Test that unisolate tasks are created for found machines."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))
    microsoft_defender_atp.add_machine(
        copy.deepcopy(common.MOCK_DATA["machine_data_ip"])
    )

    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (True, "true")
    assert "Action completed successfully" in action_output.results.output_message


@set_metadata(
    integration_config=common.CONFIG,
    parameters=DEFAULT_PARAMS,
    entities=[NOT_FOUND_ENTITY],
)
def test_create_unisolate_machine_task_machine_not_found(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
) -> None:
    """Test that only not-found machines complete with a False result (fail-closed)."""
    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (False, "false")
    assert "not found in ATP" in action_output.results.output_message


@set_metadata(integration_config=common.CONFIG, parameters={**DEFAULT_PARAMS, "Machine ID": MACHINE_ID}, entities=[])
def test_create_unisolate_machine_task_machine_id_success(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test that a Machine ID alone creates one unisolate task for that machine."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))

    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (True, "true")
    json_result = action_output.results.json_output.json_result
    assert [task["machine_id"] for task in json_result] == [MACHINE_ID]
    assert [task["machineId"] for task in _unisolate_tasks(microsoft_defender_atp)] == [MACHINE_ID]
    task_id = json_result[0]["id"]
    message = f"Unisolate machine task {task_id} was created successfully on Defender ATP Server for {MACHINE_ID}"
    assert action_output.results.output_message == message
    assert common.logged_levels(caplog, message) == ["INFO"]
    assert common.get_summary_lines(caplog) == [
        common.expected_summary("SUCCESS", "NONE", "COMPLETED", targets=1, failed=0),
    ]


@set_metadata(
    integration_config=common.CONFIG,
    parameters={**DEFAULT_PARAMS, "Machine ID": UNKNOWN_MACHINE_ID},
    entities=[],
)
def test_create_unisolate_machine_task_machine_id_not_found(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test that a Machine ID that returns 404 completes with a False result."""
    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (False, "false")
    assert "not found in ATP" in action_output.results.output_message
    assert not _unisolate_tasks(microsoft_defender_atp)
    message = f"Failed to find machine ATP by Machine ID: {UNKNOWN_MACHINE_ID}"
    assert action_output.results.output_message == f"{message}\n1 entities were not found in ATP"
    assert common.logged_levels(caplog, message) == ["WARNING"]


@set_metadata(
    integration_config=common.CONFIG,
    parameters={**DEFAULT_PARAMS, "Machine ID": common.MOCK_DATA["machine_data"]["computerDnsName"]},
    entities=[],
)
def test_create_unisolate_machine_task_hostname_as_machine_id_rejected(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
) -> None:
    """Test that a hostname typed into Machine ID is not resolved and unisolates nothing."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))

    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (False, "false")
    assert "not found in ATP" in action_output.results.output_message
    assert not _unisolate_tasks(microsoft_defender_atp)


@set_metadata(
    integration_config=common.CONFIG,
    parameters={**DEFAULT_PARAMS, "Machine ID": MACHINE_ID},
    entities=[IP_ENTITY],
)
def test_create_unisolate_machine_task_machine_id_overrides_entities(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
) -> None:
    """Test that entities are ignored when Machine ID is set."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data_ip"]))

    CreateUnisolateMachineTask.main()

    assert action_output.results.result_value in (True, "true")
    unisolated = [task["machineId"] for task in _unisolate_tasks(microsoft_defender_atp)]
    assert unisolated == [MACHINE_ID]
    assert MACHINE_IP_ID not in unisolated


@set_metadata(integration_config=common.CONFIG, parameters={**DEFAULT_PARAMS, "Machine ID": MACHINE_ID}, entities=[])
def test_create_unisolate_machine_task_active_request_exists(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test that a pending unisolate task as the newest request is reused as success."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))
    microsoft_defender_atp.create_task("Isolate", MACHINE_ID, "Succeeded", creation_time="2024-01-01T12:00:00.000Z")
    active_task = microsoft_defender_atp.create_task(
        "Unisolate",
        MACHINE_ID,
        "InProgress",
        creation_time="2024-02-01T12:00:00.000Z",
    )
    microsoft_defender_atp.set_active_request_exists(MACHINE_ID, "Unisolate")

    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (True, "true")
    json_result = action_output.results.json_output.json_result
    assert [task["id"] for task in json_result] == [active_task["id"]]
    assert len(_unisolate_tasks(microsoft_defender_atp)) == 1
    assert "already exists" in action_output.results.output_message
    assert "created successfully" not in action_output.results.output_message
    message = f"Unisolate machine task {active_task['id']} already exists on Defender ATP Server for {MACHINE_ID}"
    assert action_output.results.output_message == message
    assert common.logged_levels(caplog, message) == ["INFO"]
    assert common.get_summary_lines(caplog) == [
        common.expected_summary("SUCCESS", "NONE", "COMPLETED", targets=1, failed=0),
    ]


@set_metadata(integration_config=common.CONFIG, parameters={**DEFAULT_PARAMS, "Machine ID": MACHINE_ID}, entities=[])
def test_create_unisolate_machine_task_opposite_request_pending(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test that an old unisolate task isn't reused while an isolate is pending."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))
    microsoft_defender_atp.create_task("Unisolate", MACHINE_ID, "Succeeded", creation_time="2024-01-01T12:00:00.000Z")
    pending_task = microsoft_defender_atp.create_task(
        "Isolate",
        MACHINE_ID,
        "Pending",
        creation_time="2024-02-01T12:00:00.000Z",
    )
    microsoft_defender_atp.set_active_request_exists(MACHINE_ID, "Unisolate")

    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (False, "false")
    assert f"Isolate (task {pending_task['id']}, Pending)" in action_output.results.output_message
    error = (
        f"Machine {MACHINE_ID} already has an active request that isn't a pending unisolate task. "
        f"Newest containment task: Isolate (task {pending_task['id']}, Pending)."
    )
    assert action_output.results.output_message == f"Failed to process Machine ID {MACHINE_ID}. {error}"
    assert common.logged_levels(caplog, f"Failed to process Machine ID {MACHINE_ID}: {error}") == ["INFO"]
    assert common.logged_levels(caplog, error) == ["ERROR"]
    assert action_output.results.json_output is None


@set_metadata(
    integration_config={**common.CONFIG, "Graph API Root": "https://graph.microsoft.com"},
    parameters={**DEFAULT_PARAMS, "Machine ID": MACHINE_ID},
    entities=[],
)
def test_create_unisolate_machine_task_uses_v1_manager_with_graph_api_root(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
) -> None:
    """Test that the Defender (V1) manager is used even if Graph API Root is set."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))

    CreateUnisolateMachineTask.main()

    assert action_output.results.result_value in (True, "true")


@set_metadata(integration_config=common.CONFIG, parameters={**DEFAULT_PARAMS, "Machine ID": MACHINE_ID}, entities=[])
def test_create_unisolate_machine_task_machine_id_lookup_error_is_failure(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test that an API error while looking up the Machine ID fails instead of not-found."""
    monkeypatch.setattr(
        manager_module.MicrosoftDefenderATPManager,
        "get_machine_by_id",
        common.raise_error(manager_module.MicrosoftDefenderATPError("Internal server error")),
    )

    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (False, "false")
    assert f"Failed to process Machine ID {MACHINE_ID}" in action_output.results.output_message
    assert "not found in ATP" not in action_output.results.output_message
    assert action_output.results.output_message == f"Failed to process Machine ID {MACHINE_ID}. Internal server error"
    assert common.logged_levels(caplog, f"Failed to process Machine ID {MACHINE_ID}: Internal server error") == [
        "INFO"
    ]
    assert common.logged_levels(caplog, "Internal server error") == ["ERROR"]
    assert common.get_summary_lines(caplog) == [
        common.expected_summary(
            "FAILURE",
            "VENDOR_ERROR",
            "COMPLETED",
            targets=1,
            failed=1,
            exc_type="MicrosoftDefenderATPError",
        ),
    ]


@set_metadata(
    integration_config=common.CONFIG,
    parameters={**DEFAULT_PARAMS, "Machine ID": f"DeviceId: {MACHINE_ID}"},
    entities=[],
)
def test_create_unisolate_machine_task_prefixed_machine_id(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
) -> None:
    """Test that a Machine ID with a "DeviceId:" prefix starts the task on the bare machine ID."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))

    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (True, "true")
    assert [task["machineId"] for task in _unisolate_tasks(microsoft_defender_atp)] == [MACHINE_ID]


@set_metadata(integration_config=common.CONFIG, parameters=DEFAULT_PARAMS, entities=[HOSTNAME_ENTITY])
def test_create_unisolate_machine_task_unexpected_error_summary(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test that a non-Defender error still propagates and logs one FAILED summary line first."""
    monkeypatch.setattr(
        manager_module.MicrosoftDefenderATPManager,
        "__init__",
        common.raise_error(requests.ConnectionError("Connection refused")),
    )

    with pytest.raises(requests.ConnectionError):
        CreateUnisolateMachineTask.main()

    assert common.get_summary_lines(caplog) == [
        common.expected_summary(
            "FAILURE",
            "CONNECTION_ERROR",
            "FAILED",
            targets=1,
            failed=1,
            exc_type="ConnectionError",
        ),
    ]


@set_metadata(integration_config=common.CONFIG, parameters=DEFAULT_PARAMS, entities=[HOSTNAME_ENTITY])
def test_create_unisolate_machine_task_lookup_error_records_http_status(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An HTTP error during machine lookup records exc_type and http_status."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))
    monkeypatch.setattr(
        manager_module.MicrosoftDefenderATPManager,
        "get_machines_by_name",
        common.raise_error(manager_module.MicrosoftDefenderATPError("Rate limited", status_code=429)),
    )

    CreateUnisolateMachineTask.main()

    assert action_output.results.result_value in (False, "false")
    assert common.get_summary_lines(caplog) == [
        common.expected_summary(
            "FAILURE",
            "RATE_LIMITED",
            "COMPLETED",
            targets=1,
            failed=1,
            exc_type="MicrosoftDefenderATPError",
            http_status="429",
        ),
    ]


@set_metadata(integration_config=common.CONFIG, parameters=DEFAULT_PARAMS, entities=[HOSTNAME_ENTITY])
def test_create_unisolate_machine_task_task_error_records_http_status(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An HTTP error while starting an unisolate task records exc_type and http_status."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))
    monkeypatch.setattr(
        manager_module.MicrosoftDefenderATPManager,
        "unisolate_machine",
        common.raise_error(manager_module.MicrosoftDefenderATPError("Forbidden", status_code=403)),
    )

    CreateUnisolateMachineTask.main()

    assert action_output.results.result_value in (False, "false")
    assert common.get_summary_lines(caplog) == [
        common.expected_summary(
            "FAILURE",
            "PERMISSION_DENIED",
            "COMPLETED",
            targets=1,
            failed=1,
            exc_type="MicrosoftDefenderATPError",
            http_status="403",
        ),
    ]


@set_metadata(
    integration_config=common.CONFIG,
    parameters={**DEFAULT_PARAMS, "Machine ID": UNKNOWN_MACHINE_ID},
    entities=[],
)
def test_create_unisolate_machine_task_machine_id_not_found_summary_stays_none(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The dedicated Machine ID not-found handler keeps exc_type and http_status as NONE."""
    CreateUnisolateMachineTask.main()

    assert action_output.results.result_value in (False, "false")
    assert common.get_summary_lines(caplog) == [
        common.expected_summary("FAILURE", "ENDPOINT_NOT_FOUND", "COMPLETED", targets=1, failed=1),
    ]


@set_metadata(integration_config=common.CONFIG, parameters={**DEFAULT_PARAMS, "Machine ID": MACHINE_ID}, entities=[])
def test_create_unisolate_machine_task_machine_id_error_records_http_status(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An HTTP error in the Machine ID helper records exc_type and http_status."""
    monkeypatch.setattr(
        manager_module.MicrosoftDefenderATPManager,
        "get_machine_by_id",
        common.raise_error(manager_module.MicrosoftDefenderATPError("Server error", status_code=503)),
    )

    CreateUnisolateMachineTask.main()

    assert action_output.results.result_value in (False, "false")
    assert common.get_summary_lines(caplog) == [
        common.expected_summary(
            "FAILURE",
            "VENDOR_ERROR",
            "COMPLETED",
            targets=1,
            failed=1,
            exc_type="MicrosoftDefenderATPError",
            http_status="503",
        ),
    ]


_UNISOLATE_GUARD_SETTINGS = [
    "Login API Root",
    "Api Root",
    "Client ID",
    "Client Secret",
    "Azure Active Directory ID",
    "Verify SSL",
]


def _guard_input_context() -> SingleJson:
    return {
        "target_entities": [{"item1": HOSTNAME_ENTITY.identifier, "item2": HOSTNAME_ENTITY.entity_type}],
    }


@pytest.mark.parametrize("param_name", _UNISOLATE_GUARD_SETTINGS)
@pytest.mark.parametrize("mode", ["missing", "empty"])
def test_create_unisolate_machine_task_guard_setting_error(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    caplog: pytest.LogCaptureFixture,
    param_name: str,
    mode: str,
) -> None:
    """A missing or empty mandatory setting logs CONFIGURATION_ERROR and re-raises the original error."""
    config = dict(common.CONFIG)
    if mode == "missing":
        config.pop(param_name)
    else:
        config[param_name] = ""

    @set_metadata(
        integration_config=config,
        parameters=DEFAULT_PARAMS,
        entities=[HOSTNAME_ENTITY],
        input_context=_guard_input_context(),
    )
    def _run() -> None:
        with pytest.raises(Exception, match=f"Missing mandatory parameter {param_name}"):
            CreateUnisolateMachineTask.main()

    _run()

    assert common.get_summary_lines(caplog) == [
        common.expected_summary("FAILURE", "CONFIGURATION_ERROR", "FAILED", targets=1, failed=1, exc_type="Exception"),
    ]


@pytest.mark.parametrize("mode", ["missing", "empty"])
def test_create_unisolate_machine_task_guard_comment_error(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    caplog: pytest.LogCaptureFixture,
    mode: str,
) -> None:
    """A missing or empty mandatory Comment logs INVALID_INPUT and re-raises the original error."""
    params = {} if mode == "missing" else {"Comment": ""}

    @set_metadata(
        integration_config=common.CONFIG,
        parameters=params,
        entities=[HOSTNAME_ENTITY],
        input_context=_guard_input_context(),
    )
    def _run() -> None:
        with pytest.raises(Exception, match="Missing mandatory parameter Comment"):
            CreateUnisolateMachineTask.main()

    _run()

    assert common.get_summary_lines(caplog) == [
        common.expected_summary("FAILURE", "INVALID_INPUT", "FAILED", targets=1, failed=1, exc_type="Exception"),
    ]


@set_metadata(
    integration_config={k: v for k, v in common.CONFIG.items() if k != "Client ID"},
    parameters={},
    entities=[HOSTNAME_ENTITY],
    input_context=_guard_input_context(),
)
def test_create_unisolate_machine_task_guard_preserves_first_bad_read(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """When both Client ID and Comment are missing, Client ID fails first as CONFIGURATION_ERROR."""
    with pytest.raises(Exception, match="Missing mandatory parameter Client ID"):
        CreateUnisolateMachineTask.main()

    assert common.get_summary_lines(caplog) == [
        common.expected_summary("FAILURE", "CONFIGURATION_ERROR", "FAILED", targets=1, failed=1, exc_type="Exception"),
    ]


@set_metadata(
    integration_config={k: v for k, v in common.CONFIG.items() if k != "Api Root"},
    parameters=DEFAULT_PARAMS,
    entities=[HOSTNAME_ENTITY],
    input_context=_guard_input_context(),
)
def test_create_unisolate_machine_task_guard_broken_logger_reraises_original(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If summary logging raises inside a setup guard, the original parameter error still propagates."""
    real_info = __import__("integration_testing.logger", fromlist=["Logger"]).Logger.info
    real_warn = __import__("integration_testing.logger", fromlist=["Logger"]).Logger.warn

    def _fail_summary_info(self: object, message: str, *args: object, **kwargs: object) -> None:
        if str(message).startswith("ACTION_RESULT_SUMMARY"):
            raise RuntimeError("logger boom")
        real_info(self, message, *args, **kwargs)

    def _fail_summary_warn(self: object, message: str, *args: object, **kwargs: object) -> None:
        if str(message).startswith("Failed to log action result summary:"):
            raise RuntimeError("warn boom")
        real_warn(self, message, *args, **kwargs)

    monkeypatch.setattr("integration_testing.logger.Logger.info", _fail_summary_info)
    monkeypatch.setattr("integration_testing.logger.Logger.warn", _fail_summary_warn)

    with pytest.raises(Exception, match="Missing mandatory parameter Api Root"):
        CreateUnisolateMachineTask.main()


@set_metadata(
    integration_config={k: v for k, v in common.CONFIG.items() if k != "Api Root"},
    parameters=DEFAULT_PARAMS,
    input_context={
        "target_entities": [
            {"item1": HOSTNAME_ENTITY.identifier, "item2": HOSTNAME_ENTITY.entity_type},
            {"item1": "a" * 64, "item2": EntityTypesEnum.FILE_HASH.value},
        ],
    },
)
def test_create_unisolate_machine_task_guard_no_lazy_load(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Setup guard counts from target_entity_ids without touching target_entities or _load_target_entities."""
    with (
        unittest.mock.patch.object(
            SiemplifyAction,
            "target_entities",
            new_callable=unittest.mock.PropertyMock,
            side_effect=AssertionError("target_entities must not be accessed"),
        ) as target_entities_mock,
        unittest.mock.patch.object(SiemplifyAction, "_load_target_entities") as load_mock,
        pytest.raises(Exception, match="Missing mandatory parameter Api Root"),
    ):
        CreateUnisolateMachineTask.main()

    assert target_entities_mock.call_count == 0
    assert load_mock.call_count == 0
    assert common.get_summary_lines(caplog) == [
        common.expected_summary(
            "FAILURE",
            "CONFIGURATION_ERROR",
            "FAILED",
            targets=1,
            failed=1,
            skipped=1,
            exc_type="Exception",
        ),
    ]


@set_metadata(
    integration_config=common.CONFIG,
    parameters=DEFAULT_PARAMS,
    entities=[HOSTNAME_ENTITY, copy.deepcopy(HOSTNAME_ENTITY), IP_ENTITY],
)
def test_create_unisolate_machine_task_repeated_key_recovered_peer_502(
    microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A repeated key that fails 500 then succeeds drops its record, so the peer 502 is reported."""
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data_ip"]))
    real_get_by_name = manager_module.MicrosoftDefenderATPManager.get_machines_by_name
    calls = 0

    def _fail_once(self: manager_module.MicrosoftDefenderATPManager, starts_with_name: str) -> object:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise manager_module.MicrosoftDefenderATPError("first fail", status_code=500)
        return real_get_by_name(self, starts_with_name)

    real_get_machines = manager_module.MicrosoftDefenderATPManager.get_machines

    def _fail_ip_lookup(
        self: manager_module.MicrosoftDefenderATPManager,
        *args: object,
        **kwargs: object,
    ) -> object:
        if kwargs.get("ip") is not None:
            raise manager_module.MicrosoftDefenderATPError("peer fail", status_code=502)
        return real_get_machines(self, *args, **kwargs)

    monkeypatch.setattr(manager_module.MicrosoftDefenderATPManager, "get_machines_by_name", _fail_once)
    monkeypatch.setattr(manager_module.MicrosoftDefenderATPManager, "get_machines", _fail_ip_lookup)

    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert common.get_summary_lines(caplog) == [
        common.expected_summary(
            "PARTIAL_SUCCESS",
            "VENDOR_ERROR",
            "COMPLETED",
            targets=2,
            failed=1,
            exc_type="MicrosoftDefenderATPError",
            http_status="502",
        ),
    ]


@set_metadata(
    integration_config=common.CONFIG,
    parameters=DEFAULT_PARAMS,
    entities=[HOSTNAME_ENTITY, copy.deepcopy(HOSTNAME_ENTITY)],
)
def test_create_unisolate_machine_task_repeated_key_replaced_500_to_502(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A repeated key failing 500 then 502 reports the surviving 502."""
    responses = iter(
        [
            manager_module.MicrosoftDefenderATPError("first fail", status_code=500),
            manager_module.MicrosoftDefenderATPError("second fail", status_code=502),
        ]
    )

    def _fail_each(self: manager_module.MicrosoftDefenderATPManager, starts_with_name: str) -> object:
        raise next(responses)

    monkeypatch.setattr(manager_module.MicrosoftDefenderATPManager, "get_machines_by_name", _fail_each)

    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert common.get_summary_lines(caplog) == [
        common.expected_summary(
            "FAILURE",
            "VENDOR_ERROR",
            "COMPLETED",
            targets=1,
            failed=1,
            exc_type="MicrosoftDefenderATPError",
            http_status="502",
        ),
    ]


@set_metadata(
    integration_config=common.CONFIG,
    parameters=DEFAULT_PARAMS,
    entities=[HOSTNAME_ENTITY, IP_ENTITY],
)
def test_create_unisolate_machine_task_two_keys_reports_first_written(
    _microsoft_defender_atp: MicrosoftDefenderATP,
    _script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """When two distinct keys both remain failed, the first-written failure is reported."""
    monkeypatch.setattr(
        manager_module.MicrosoftDefenderATPManager,
        "get_machines_by_name",
        common.raise_error(manager_module.MicrosoftDefenderATPError("first fail", status_code=500)),
    )
    monkeypatch.setattr(
        manager_module.MicrosoftDefenderATPManager,
        "get_machines",
        common.raise_error(manager_module.MicrosoftDefenderATPError("second fail", status_code=502)),
    )

    CreateUnisolateMachineTask.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert common.get_summary_lines(caplog) == [
        common.expected_summary(
            "FAILURE",
            "VENDOR_ERROR",
            "COMPLETED",
            targets=2,
            failed=2,
            exc_type="MicrosoftDefenderATPError",
            http_status="500",
        ),
    ]
