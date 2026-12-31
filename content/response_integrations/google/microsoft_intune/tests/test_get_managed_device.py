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

from unittest.mock import MagicMock, patch

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyDataModel import EntityTypes

from microsoft_intune.actions import GetManagedDevice
from microsoft_intune.core.datamodels import Device, GetManageDeviceData
from microsoft_intune.core.exceptions import (
    MicrosoftIntuneBadRequestError,
    MicrosoftIntuneNotFoundError,
    MicrosoftIntuneServerError,
)

HOST_ID_1 = "f83f9138-0000-0000-0000-000000000001"
HOST_ID_2 = "f83f9138-0000-0000-0000-000000000002"


def _make_siemplify(
    host_name: str = "",
    host_id: str = "",
    target_entities: list[MagicMock] | None = None,
) -> MagicMock:
    """Create a mocked SiemplifyAction instance for GetManagedDevice."""
    siemplify = MagicMock()
    siemplify.LOGGER = MagicMock()
    siemplify.result = MagicMock()
    siemplify.target_entities = target_entities or []
    siemplify.parameters = {
        "Host Name": host_name,
        "Host Id": host_id,
    }
    config = {
        "Azure AD endpoint": "https://login.microsoftonline.com",
        "Microsoft Graph Endpoint": "https://graph.microsoft.com",
        "Client ID": "client-id",
        "Client Secret Value": "client-secret",
        "Azure Active Directory ID": "tenant-id",
        "Verify SSL": "true",
    }
    siemplify.get_configuration.return_value = config
    return siemplify


def _make_device_data(device_id: str, device_name: str) -> GetManageDeviceData:
    raw = {"id": device_id, "deviceName": device_name}
    return GetManageDeviceData(raw_data=raw)


def _make_device(
    device_id: str, device_name: str, last_sync_date: str
) -> Device:
    return Device(
        item_data={
            "id": device_id,
            "deviceName": device_name,
            "lastSyncDateTime": last_sync_date,
        },
        device_id=device_id,
        user_id="user-1",
        device_name=device_name,
        operating_system="Windows",
        compliance_state="compliant",
        enrolled_date="2026-01-01T00:00:00Z",
        last_sync_date=last_sync_date,
    )


def _make_entity(identifier: str, entity_type: str = EntityTypes.HOSTNAME) -> MagicMock:
    entity = MagicMock()
    entity.identifier = identifier
    entity.entity_type = entity_type
    entity.additional_properties = {"OriginalIdentifier": identifier}
    return entity


class TestGetManagedDeviceAction:
    def test_host_id_success(self) -> None:
        siemplify = _make_siemplify(host_id=HOST_ID_1)
        manager = MagicMock()
        manager.get_managed_device.return_value = _make_device_data(
            HOST_ID_1, "HOST-1"
        )

        with (
            patch.object(GetManagedDevice, "SiemplifyAction", return_value=siemplify),
            patch.object(
                GetManagedDevice, "MicrosoftIntuneManager", return_value=manager
            ),
        ):
            GetManagedDevice.main()

        manager.get_managed_device.assert_called_once_with(HOST_ID_1)
        manager.list_all_managed_devices.assert_not_called()
        siemplify.result.add_result_json.assert_called_once()
        output_message, result_value, status = siemplify.end.call_args.args
        assert status == EXECUTION_STATE_COMPLETED
        assert result_value is True
        assert HOST_ID_1 in output_message

    def test_host_id_not_found_and_bad_request_are_skipped(self) -> None:
        siemplify = _make_siemplify(host_id=f"{HOST_ID_1}, {HOST_ID_2}, ../users")
        manager = MagicMock()
        manager.get_managed_device.side_effect = [
            _make_device_data(HOST_ID_1, "HOST-1"),
            MicrosoftIntuneNotFoundError("Not found"),
            MicrosoftIntuneBadRequestError("Invalid host ID"),
        ]

        with (
            patch.object(GetManagedDevice, "SiemplifyAction", return_value=siemplify),
            patch.object(
                GetManagedDevice, "MicrosoftIntuneManager", return_value=manager
            ),
        ):
            GetManagedDevice.main()

        output_message, result_value, status = siemplify.end.call_args.args
        assert status == EXECUTION_STATE_COMPLETED
        assert result_value is True
        assert HOST_ID_1 in output_message
        assert HOST_ID_2 in output_message
        assert "../users" in output_message

    def test_host_id_all_not_found_sets_result_false(self) -> None:
        siemplify = _make_siemplify(host_id=HOST_ID_1)
        manager = MagicMock()
        manager.get_managed_device.side_effect = MicrosoftIntuneNotFoundError(
            "Not found"
        )

        with (
            patch.object(GetManagedDevice, "SiemplifyAction", return_value=siemplify),
            patch.object(
                GetManagedDevice, "MicrosoftIntuneManager", return_value=manager
            ),
        ):
            GetManagedDevice.main()

        output_message, result_value, status = siemplify.end.call_args.args
        assert status == EXECUTION_STATE_COMPLETED
        assert result_value is False
        assert (
            f"The following host id was not found in the Microsoft Intune: {HOST_ID_1}"
            in output_message
        )
        assert "No tasks were created" not in output_message
        siemplify.result.add_result_json.assert_not_called()

    def test_host_id_server_error_fails_action(self) -> None:
        siemplify = _make_siemplify(host_id=HOST_ID_1)
        manager = MagicMock()
        manager.get_managed_device.side_effect = MicrosoftIntuneServerError(
            "Internal server error"
        )

        with (
            patch.object(GetManagedDevice, "SiemplifyAction", return_value=siemplify),
            patch.object(
                GetManagedDevice, "MicrosoftIntuneManager", return_value=manager
            ),
        ):
            GetManagedDevice.main()

        output_message, result_value, status = siemplify.end.call_args.args
        assert status == EXECUTION_STATE_FAILED
        assert result_value is False
        assert 'Error executing action "Get Managed Device"' in output_message
        assert "Internal server error" in output_message
        siemplify.LOGGER.error.assert_called()

    def test_host_name_lookup_and_multiple_agents(self) -> None:
        siemplify = _make_siemplify(host_name="HOST-1")
        manager = MagicMock()
        manager.get_managed_devices_by_name.return_value = [
            _make_device(HOST_ID_1, "HOST-1", "2026-11-01T10:00:00Z"),
            _make_device(HOST_ID_2, "host-1", "2026-12-15T10:00:00Z"),
        ]
        manager.get_managed_device.return_value = _make_device_data(
            HOST_ID_2, "host-1"
        )

        with (
            patch.object(GetManagedDevice, "SiemplifyAction", return_value=siemplify),
            patch.object(
                GetManagedDevice, "MicrosoftIntuneManager", return_value=manager
            ),
        ):
            GetManagedDevice.main()

        manager.get_managed_devices_by_name.assert_called_once_with("HOST-1")
        manager.get_managed_device.assert_called_once_with(HOST_ID_2)
        siemplify.result.add_result_json.assert_called_once()
        output_message, result_value, status = siemplify.end.call_args.args
        assert status == EXECUTION_STATE_COMPLETED
        assert result_value is True
        assert "Multiple managed devices were found" in output_message

    def test_host_name_from_target_entity(self) -> None:
        entity = _make_entity("ENTITY-HOST")
        siemplify = _make_siemplify(target_entities=[entity])
        manager = MagicMock()
        manager.get_managed_devices_by_name.return_value = [
            _make_device(HOST_ID_1, "ENTITY-HOST", "2026-12-15T10:00:00Z")
        ]
        manager.get_managed_device.return_value = _make_device_data(
            HOST_ID_1, "ENTITY-HOST"
        )

        with (
            patch.object(GetManagedDevice, "SiemplifyAction", return_value=siemplify),
            patch.object(
                GetManagedDevice, "MicrosoftIntuneManager", return_value=manager
            ),
        ):
            GetManagedDevice.main()

        manager.get_managed_devices_by_name.assert_called_once_with("ENTITY-HOST")
        manager.get_managed_device.assert_called_once_with(HOST_ID_1)
        _, result_value, status = siemplify.end.call_args.args
        assert status == EXECUTION_STATE_COMPLETED
        assert result_value is True

    def test_host_name_not_found(self) -> None:
        siemplify = _make_siemplify(host_name="MISSING-HOST")
        manager = MagicMock()
        manager.get_managed_devices_by_name.return_value = []

        with (
            patch.object(GetManagedDevice, "SiemplifyAction", return_value=siemplify),
            patch.object(
                GetManagedDevice, "MicrosoftIntuneManager", return_value=manager
            ),
        ):
            GetManagedDevice.main()

        manager.get_managed_device.assert_not_called()
        output_message, result_value, status = siemplify.end.call_args.args
        assert status == EXECUTION_STATE_COMPLETED
        assert result_value is False
        assert (
            "The following hostname was not found in the Microsoft Intune: MISSING-HOST"
            in output_message
        )
        assert "No tasks were created" not in output_message

    def test_host_name_deleted_between_query_and_fetch_is_skipped(self) -> None:
        siemplify = _make_siemplify(host_name="GONE-HOST, OK-HOST")
        manager = MagicMock()
        manager.get_managed_devices_by_name.side_effect = [
            [_make_device(HOST_ID_1, "GONE-HOST", "2026-12-15T10:00:00Z")],
            [_make_device(HOST_ID_2, "OK-HOST", "2026-12-15T10:00:00Z")],
        ]
        manager.get_managed_device.side_effect = [
            MicrosoftIntuneNotFoundError("Device deleted"),
            _make_device_data(HOST_ID_2, "OK-HOST"),
        ]

        with (
            patch.object(GetManagedDevice, "SiemplifyAction", return_value=siemplify),
            patch.object(
                GetManagedDevice, "MicrosoftIntuneManager", return_value=manager
            ),
        ):
            GetManagedDevice.main()

        output_message, result_value, status = siemplify.end.call_args.args
        assert status == EXECUTION_STATE_COMPLETED
        assert result_value is True
        assert "OK-HOST" in output_message
        assert "GONE-HOST" in output_message

    def test_missing_host_id_and_host_name_fails(self) -> None:
        siemplify = _make_siemplify()

        with patch.object(GetManagedDevice, "SiemplifyAction", return_value=siemplify):
            GetManagedDevice.main()

        output_message, result_value, status = siemplify.end.call_args.args
        assert status == EXECUTION_STATE_FAILED
        assert result_value is False
        assert 'Error executing action "Get Managed Device"' in output_message
        siemplify.LOGGER.error.assert_called()
