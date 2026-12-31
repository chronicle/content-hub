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

import json
from typing import TYPE_CHECKING
from unittest.mock import Mock

import pytest
import requests

from microsoft_intune.core import MicrosoftIntuneParser as parser
from microsoft_intune.core.datamodels import Device
from microsoft_intune.core.exceptions import (
    MicrosoftIntuneBadRequestError,
    MicrosoftIntuneManagerError,
    MicrosoftIntuneNotFoundError,
    MicrosoftIntuneServerError,
)
from microsoft_intune.core.MicrosoftIntuneManager import (
    DEFAULT_REQUEST_TIMEOUT,
    MicrosoftIntuneManager,
)
from microsoft_intune.core.UtilsManager import (
    check_multiple_host_id_exists,
    get_valid_host_id_by_name,
    is_valid_host,
)

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

GRAPH_ENDPOINT = "https://graph.microsoft.com"
MANAGED_DEVICES_URL = f"{GRAPH_ENDPOINT}/v1.0/deviceManagement/managedDevices"
NEXT_PAGE_URL = f"{MANAGED_DEVICES_URL}?$skiptoken=page2"
HOST_ID = "f83f9138-0000-0000-0000-000000000000"


def build_response(
    status_code: int,
    payload: SingleJson | None = None,
    url: str = MANAGED_DEVICES_URL,
) -> requests.Response:
    """Build a real requests.Response so validate_response runs unmocked."""
    response = requests.Response()
    response.status_code = status_code
    response.url = url
    response.reason = "Test"
    response._content = json.dumps(payload or {}).encode()
    return response


def device_item(
    device_id: str,
    device_name: str,
    last_sync: str = "2026-12-01T10:00:00Z",
) -> SingleJson:
    return {
        "id": device_id,
        "deviceName": device_name,
        "lastSyncDateTime": last_sync,
    }


def page_url(page: int) -> str:
    return f"{MANAGED_DEVICES_URL}?$skiptoken=page{page}"


@pytest.fixture
def manager() -> MicrosoftIntuneManager:
    """Manager with a mocked session and no token generation."""
    instance = MicrosoftIntuneManager.__new__(MicrosoftIntuneManager)
    instance.azure_ad_endpoint = "https://login.microsoftonline.com"
    instance.microsoft_graph_endpoint = GRAPH_ENDPOINT
    instance.logger = None
    instance.session = Mock()
    return instance


class TestGetManagedDevicesByName:
    def test_single_page_returns_devices_and_sends_filter(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.return_value = build_response(
            200, {"value": [device_item("id-1", "HOST-1")]}
        )

        devices = manager.get_managed_devices_by_name("HOST-1")

        assert len(devices) == 1
        assert isinstance(devices[0], Device)
        assert devices[0].device_id == "id-1"
        assert devices[0].host_name == "HOST-1"
        manager.session.request.assert_called_once_with(
            "GET",
            MANAGED_DEVICES_URL,
            params={"$filter": "deviceName eq 'HOST-1'"},
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )

    def test_follows_next_link_across_pages(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.side_effect = [
            build_response(
                200,
                {
                    "value": [device_item("id-1", "HOST-1")],
                    "@odata.nextLink": NEXT_PAGE_URL,
                },
            ),
            build_response(
                200,
                {"value": [device_item("id-2", "host-1")]},
                url=NEXT_PAGE_URL,
            ),
        ]

        devices = manager.get_managed_devices_by_name("HOST-1")

        assert [device.device_id for device in devices] == ["id-1", "id-2"]
        assert manager.session.request.call_count == 2
        first_call, second_call = manager.session.request.call_args_list
        assert first_call.args == ("GET", MANAGED_DEVICES_URL)
        assert first_call.kwargs == {
            "params": {"$filter": "deviceName eq 'HOST-1'"},
            "timeout": DEFAULT_REQUEST_TIMEOUT,
        }
        # The nextLink already carries the query, so params must not be resent.
        assert second_call.args == ("GET", NEXT_PAGE_URL)
        assert second_call.kwargs == {
            "params": None,
            "timeout": DEFAULT_REQUEST_TIMEOUT,
        }

    @pytest.mark.parametrize(
        "payload",
        [{"value": None}, {}, {"value": []}],
        ids=["null_value", "missing_value", "empty_value"],
    )
    def test_null_or_missing_value_returns_empty_list(
        self,
        manager: MicrosoftIntuneManager,
        payload: SingleJson,
    ) -> None:
        manager.session.request.return_value = build_response(200, payload)

        assert manager.get_managed_devices_by_name("HOST-1") == []

    def test_single_quote_in_name_is_escaped(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.return_value = build_response(
            200, {"value": [device_item("id-1", "O'Brien's PC")]}
        )

        devices = manager.get_managed_devices_by_name("O'Brien's PC")

        assert devices[0].host_name == "O'Brien's PC"
        manager.session.request.assert_called_once_with(
            "GET",
            MANAGED_DEVICES_URL,
            params={"$filter": "deviceName eq 'O''Brien''s PC'"},
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )

    def test_name_is_stripped_before_filtering(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.return_value = build_response(
            200, {"value": []}
        )

        manager.get_managed_devices_by_name("  HOST-1  ")

        manager.session.request.assert_called_once_with(
            "GET",
            MANAGED_DEVICES_URL,
            params={"$filter": "deviceName eq 'HOST-1'"},
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )

    def test_error_response_raises(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.return_value = build_response(
            400, {"message": "Invalid filter clause"}
        )

        with pytest.raises(MicrosoftIntuneBadRequestError):
            manager.get_managed_devices_by_name("HOST-1")


class TestPagination:
    """Paging through @odata.nextLink in get_managed_devices_by_name."""

    def test_three_pages_are_combined_in_order(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.side_effect = [
            build_response(
                200,
                {
                    "value": [device_item("id-1", "HOST-1")],
                    "@odata.nextLink": page_url(2),
                },
            ),
            build_response(
                200,
                {
                    "value": [device_item("id-2", "HOST-1")],
                    "@odata.nextLink": page_url(3),
                },
                url=page_url(2),
            ),
            build_response(
                200,
                {"value": [device_item("id-3", "HOST-1")]},
                url=page_url(3),
            ),
        ]

        devices = manager.get_managed_devices_by_name("HOST-1")

        assert [device.device_id for device in devices] == [
            "id-1",
            "id-2",
            "id-3",
        ]
        requested_urls = [
            call.args[1] for call in manager.session.request.call_args_list
        ]
        assert requested_urls == [
            MANAGED_DEVICES_URL,
            page_url(2),
            page_url(3),
        ]
        # Only the first request carries the $filter param.
        sent_params = [
            call.kwargs["params"]
            for call in manager.session.request.call_args_list
        ]
        assert sent_params == [
            {"$filter": "deviceName eq 'HOST-1'"},
            None,
            None,
        ]

    def test_no_next_link_makes_a_single_request(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.return_value = build_response(
            200, {"value": [device_item("id-1", "HOST-1")]}
        )

        manager.get_managed_devices_by_name("HOST-1")

        assert manager.session.request.call_count == 1

    def test_null_next_link_stops_paging(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.return_value = build_response(
            200,
            {
                "value": [device_item("id-1", "HOST-1")],
                "@odata.nextLink": None,
            },
        )

        devices = manager.get_managed_devices_by_name("HOST-1")

        assert len(devices) == 1
        assert manager.session.request.call_count == 1

    @pytest.mark.parametrize(
        "middle_page",
        [{"value": []}, {"value": None}, {}],
        ids=["empty_value", "null_value", "missing_value"],
    )
    def test_empty_middle_page_continues_to_next_page(
        self,
        manager: MicrosoftIntuneManager,
        middle_page: SingleJson,
    ) -> None:
        manager.session.request.side_effect = [
            build_response(
                200,
                {
                    "value": [device_item("id-1", "HOST-1")],
                    "@odata.nextLink": page_url(2),
                },
            ),
            build_response(
                200,
                {**middle_page, "@odata.nextLink": page_url(3)},
                url=page_url(2),
            ),
            build_response(
                200,
                {"value": [device_item("id-3", "HOST-1")]},
                url=page_url(3),
            ),
        ]

        devices = manager.get_managed_devices_by_name("HOST-1")

        assert [device.device_id for device in devices] == ["id-1", "id-3"]
        assert manager.session.request.call_count == 3

    def test_error_on_later_page_raises(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.side_effect = [
            build_response(
                200,
                {
                    "value": [device_item("id-1", "HOST-1")],
                    "@odata.nextLink": page_url(2),
                },
            ),
            build_response(
                500,
                {"message": "Internal server error"},
                url=page_url(2),
            ),
        ]

        with pytest.raises(MicrosoftIntuneServerError) as error:
            manager.get_managed_devices_by_name("HOST-1")

        assert isinstance(error.value, MicrosoftIntuneManagerError)
        assert manager.session.request.call_count == 2

    def test_duplicates_on_later_pages_are_returned(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        # Old full-scan logic stopped early and could miss later duplicates.
        manager.session.request.side_effect = [
            build_response(
                200,
                {
                    "value": [
                        device_item("old", "HOST-1", "2026-11-01T10:00:00Z")
                    ],
                    "@odata.nextLink": page_url(2),
                },
            ),
            build_response(
                200,
                {
                    "value": [
                        device_item("new", "host-1", "2026-12-15T10:00:00Z")
                    ]
                },
                url=page_url(2),
            ),
        ]

        devices = manager.get_managed_devices_by_name("HOST-1")

        assert check_multiple_host_id_exists(devices, "HOST-1")
        assert get_valid_host_id_by_name(devices, "HOST-1") == "new"

    def test_repeated_next_link_stops_pagination_cycle(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.side_effect = [
            build_response(
                200,
                {
                    "value": [device_item("id-1", "HOST-1")],
                    "@odata.nextLink": page_url(2),
                },
            ),
            build_response(
                200,
                {
                    "value": [device_item("id-2", "HOST-1")],
                    "@odata.nextLink": page_url(2),
                },
                url=page_url(2),
            ),
        ]

        devices = manager.get_managed_devices_by_name("HOST-1")

        assert [device.device_id for device in devices] == ["id-1", "id-2"]
        assert manager.session.request.call_count == 2

    def test_non_dict_json_response_stops_safely(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        response = build_response(200)
        response._content = b'["unexpected"]'
        manager.session.request.return_value = response

        assert manager.get_managed_devices_by_name("HOST-1") == []


class TestNotFoundHandling:
    def test_get_managed_device_404_raises_not_found_error(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.get.return_value = build_response(
            404, {"message": "Resource not found"}
        )

        with pytest.raises(MicrosoftIntuneNotFoundError) as error:
            manager.get_managed_device(HOST_ID)

        assert "Resource not found" in str(error.value)

    def test_not_found_error_is_a_manager_error(self) -> None:
        # Existing callers that catch MicrosoftIntuneManagerError keep working.
        assert issubclass(
            MicrosoftIntuneNotFoundError, MicrosoftIntuneManagerError
        )

    def test_404_with_non_json_body_still_raises_not_found_error(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        response = build_response(404)
        response._content = b"Not Found"
        manager.session.get.return_value = response

        with pytest.raises(MicrosoftIntuneNotFoundError) as error:
            manager.get_managed_device(HOST_ID)

        assert "Not Found" in str(error.value)

    def test_get_managed_device_400_raises_bad_request_error(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        # Malformed Host IDs return 400; the action catches this and skips.
        manager.session.get.return_value = build_response(
            400, {"message": "Invalid key"}
        )

        with pytest.raises(MicrosoftIntuneBadRequestError):
            manager.get_managed_device("not-a-guid")

    def test_get_managed_device_500_raises_server_error(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        # Server errors (500) must raise MicrosoftIntuneServerError so
        # GetManagedDevice fails instead of skipping while other actions
        # catching MicrosoftIntuneBadRequestError keep backward compatibility.
        manager.logger = Mock()
        manager.session.get.return_value = build_response(
            500, {"message": "Internal server error"}
        )

        with pytest.raises(MicrosoftIntuneServerError) as error:
            manager.get_managed_device(HOST_ID)

        assert isinstance(error.value, MicrosoftIntuneManagerError)
        assert isinstance(error.value, MicrosoftIntuneBadRequestError)
        assert not isinstance(error.value, MicrosoftIntuneNotFoundError)
        assert "Internal server error" in str(error.value)
        manager.logger.error.assert_not_called()

    @pytest.mark.parametrize(
        "invalid_host_id",
        [
            "",
            "   ",
            ".",
            "..",
            "../users",
            "../../users",
            "../../users/1234",
            "?$top=1",
            f"{HOST_ID}/detectedApps",
            "device/extra",
            "device\\extra",
            "device?filter=true",
            "device#fragment",
            "%2e%2e%2fusers",
        ],
    )
    def test_get_managed_device_rejects_unsafe_host_id(
        self,
        manager: MicrosoftIntuneManager,
        invalid_host_id: str,
    ) -> None:
        with pytest.raises(MicrosoftIntuneBadRequestError):
            manager.get_managed_device(invalid_host_id)

        manager.session.get.assert_not_called()

    def test_other_error_with_non_json_body_raises_manager_error(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        response = build_response(403)
        response._content = b"<html>Forbidden</html>"
        manager.session.get.return_value = response

        with pytest.raises(MicrosoftIntuneManagerError) as error:
            manager.get_managed_device(HOST_ID)

        assert not isinstance(error.value, MicrosoftIntuneNotFoundError)


class TestDeviceNameCaseSensitivity:
    """Host name matching must not depend on upper/lower case.

    The server-side `deviceName eq` filter is relied on to return matches
    of any case; these tests cover the client side: the name is sent
    unchanged, server results of any case are kept, and the matching
    helpers used by Get Managed Device compare with casefold.
    """

    @pytest.mark.parametrize("host_name", ["host-1", "HOST-1", "Host-1"])
    def test_name_case_is_preserved_in_filter(
        self,
        manager: MicrosoftIntuneManager,
        host_name: str,
    ) -> None:
        manager.session.request.return_value = build_response(
            200, {"value": []}
        )

        manager.get_managed_devices_by_name(host_name)

        manager.session.request.assert_called_once_with(
            "GET",
            MANAGED_DEVICES_URL,
            params={"$filter": f"deviceName eq '{host_name}'"},
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )

    def test_results_with_different_case_are_not_dropped(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.return_value = build_response(
            200,
            {
                "value": [
                    device_item("id-1", "HOST-1"),
                    device_item("id-2", "host-1"),
                    device_item("id-3", "Host-1"),
                ]
            },
        )

        devices = manager.get_managed_devices_by_name("host-1")

        assert [device.host_name for device in devices] == [
            "HOST-1",
            "host-1",
            "Host-1",
        ]

    @pytest.mark.parametrize(
        ("queried_name", "stored_name"),
        [
            ("host-1", "HOST-1"),
            ("HOST-1", "host-1"),
            ("Host-1", "hOST-1"),
            ("STRASSE-PC", "straße-pc"),
        ],
        ids=["lower_vs_upper", "upper_vs_lower", "mixed", "casefold_unicode"],
    )
    def test_is_valid_host_ignores_case(
        self,
        manager: MicrosoftIntuneManager,
        queried_name: str,
        stored_name: str,
    ) -> None:
        manager.session.request.return_value = build_response(
            200, {"value": [device_item("id-1", stored_name)]}
        )

        devices = manager.get_managed_devices_by_name(queried_name)

        assert is_valid_host(devices, queried_name, is_host_id=False)
        assert get_valid_host_id_by_name(devices, queried_name) == "id-1"

    def test_is_valid_host_rejects_different_name(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.return_value = build_response(
            200, {"value": [device_item("id-1", "HOST-10")]}
        )

        devices = manager.get_managed_devices_by_name("host-1")

        assert not is_valid_host(devices, "host-1", is_host_id=False)
        assert get_valid_host_id_by_name(devices, "host-1") is None

    def test_case_variants_count_as_duplicates_and_newest_wins(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.request.return_value = build_response(
            200,
            {
                "value": [
                    device_item("old", "HOST-1", "2026-11-01T10:00:00Z"),
                    device_item("new", "host-1", "2026-12-15T10:00:00Z"),
                ]
            },
        )

        devices = manager.get_managed_devices_by_name("Host-1")

        assert check_multiple_host_id_exists(devices, "Host-1")
        assert get_valid_host_id_by_name(devices, "Host-1") == "new"


class TestExtractErrorMessage:
    @pytest.mark.parametrize(
        ("payload", "expected"),
        [
            (
                {
                    "error": {
                        "code": "InternalServerError",
                        "message": "Simulated Microsoft Graph 500 server failure",
                    }
                },
                "InternalServerError: Simulated Microsoft Graph 500 server failure",
            ),
            (
                {
                    "error": {
                        "code": "TooManyRequests",
                        "message": "Rate limit exceeded",
                    }
                },
                "TooManyRequests: Rate limit exceeded",
            ),
            (
                {"error": {"message": "Device not found"}},
                "Device not found",
            ),
            (
                {"error": {"code": "ResourceNotFound"}},
                "ResourceNotFound",
            ),
            (
                {
                    "error": "invalid_client",
                    "error_description": "AADSTS7000215: Invalid client secret.",
                },
                "invalid_client: AADSTS7000215: Invalid client secret.",
            ),
            (
                {"error_description": "AADSTS500011: Resource not found."},
                "AADSTS500011: Resource not found.",
            ),
            (
                {"error": "access_denied"},
                "access_denied",
            ),
            (
                {"messages": [{"text": "Legacy list message"}]},
                "Legacy list message",
            ),
            (
                {"message": "Legacy top-level message"},
                "Legacy top-level message",
            ),
            (
                {},
                "Error message is not available",
            ),
        ],
    )
    def test_extract_error_message_schemas(
        self,
        payload: SingleJson,
        expected: str,
    ) -> None:
        assert parser.extract_error_message(payload) == expected

    def test_graph_500_error_message_propagates_through_manager(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.get.return_value = build_response(
            500,
            {
                "error": {
                    "code": "InternalServerError",
                    "message": "Simulated Microsoft Graph 500 server failure",
                }
            },
        )

        with pytest.raises(MicrosoftIntuneServerError) as error:
            manager.get_managed_device(HOST_ID)

        assert (
            str(error.value)
            == "InternalServerError: Simulated Microsoft Graph 500 server failure"
        )

    def test_graph_429_error_message_propagates_through_manager(
        self,
        manager: MicrosoftIntuneManager,
    ) -> None:
        manager.session.get.return_value = build_response(
            429,
            {
                "error": {
                    "code": "TooManyRequests",
                    "message": "Too many requests",
                }
            },
        )

        with pytest.raises(MicrosoftIntuneManagerError) as error:
            manager.get_managed_device(HOST_ID)

        assert str(error.value) == "TooManyRequests: Too many requests"
