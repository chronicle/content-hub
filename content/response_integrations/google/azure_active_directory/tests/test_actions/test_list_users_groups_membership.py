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

from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
from soar_sdk.ScriptResult import (
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_FAILED,
    EXECUTION_STATE_TIMEDOUT,
)
from soar_sdk.SiemplifyDataModel import EntityTypes

from azure_active_directory.actions import ListUsersGroupsMembership
from azure_active_directory.actions.ListUsersGroupsMembership import main
from azure_active_directory.core import AzureADManager as manager_module
from azure_active_directory.core.constants import DEFAULT_REQUEST_TIMEOUT
from azure_active_directory.tests.conftest import (
    LegacyActionOutput,
    LegacyJsonResults,
    MockSiemplifyEntity,
)
from azure_active_directory.tests.core.product import AzureADProduct
from azure_active_directory.tests.core.session import AzureADSession, MockResponse

USER_EMAIL = "alice@contoso.com"
SECOND_USER_EMAIL = "bob@contoso.com"
MISSING_USER_EMAIL = "missing@contoso.com"
GROUP_ID_1 = "group-id-111"
GROUP_ID_2 = "group-id-222"
_GROUP_1 = {
    "id": GROUP_ID_1,
    "displayName": "Security Team",
    "description": "Security group",
    "createdDateTime": "2024-01-01T00:00:00Z",
    "groupTypes": [],
    "securityEnabled": True,
    "mailEnabled": False,
    "mailNickname": "secteam",
    "onPremisesSamAccountName": None,
}
_GROUP_2 = {
    "id": GROUP_ID_2,
    "displayName": "Engineering",
    "description": "Engineering group",
    "createdDateTime": "2024-01-02T00:00:00Z",
    "groupTypes": ["Unified"],
    "securityEnabled": False,
    "mailEnabled": True,
    "mailNickname": "eng",
    "onPremisesSamAccountName": None,
}


def _set_default_params(action_params: dict[str, Any], **overrides: Any) -> None:
    defaults = {
        "User Name": None,
        "Return Only Security Enabled Groups": False,
        "Return Detailed Groups Information": False,
        "Filter Key": "Select One",
        "Filter Logic": None,
        "Filter Value": None,
        "Max Records To Return": 50,
    }
    defaults.update(overrides)
    action_params.update(defaults)


class TestListUsersGroupsMembership:
    def test_list_groups_for_entity_success(
        self,
        product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test listing group memberships for a USER entity."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_group(GROUP_ID_2, _GROUP_2)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1, GROUP_ID_2])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        assert "Successfully found groups" in action_output.output_message
        assert USER_EMAIL in action_output.output_message
        assert json_results.json_results == [
            {
                "Entity": USER_EMAIL,
                "EntityResult": [
                    {"id": GROUP_ID_1, "displayName": "Security Team"},
                    {"id": GROUP_ID_2, "displayName": "Engineering"},
                ],
            }
        ]
        mock_siemplify.result.add_data_table.assert_called_once()
        table_title, table_csv = mock_siemplify.result.add_data_table.call_args.args
        assert table_title == f"{USER_EMAIL} Groups Memberships"
        assert table_csv[0] == "Id,Display Name"

    def test_list_groups_does_not_fetch_all_directory_groups(
        self,
        product: AzureADProduct,
        script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Ensure action uses transitiveMemberOf and never enumerates v1.0/groups."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        for idx in range(25):
            product.add_group(
                f"unrelated-group-{idx}",
                {
                    "id": f"unrelated-group-{idx}",
                    "displayName": f"Unrelated Group {idx}",
                    "description": "Tenant-wide group",
                    "securityEnabled": True,
                },
            )
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        assert json_results.json_results == [
            {
                "Entity": USER_EMAIL,
                "EntityResult": [
                    {"id": GROUP_ID_1, "displayName": "Security Team"}
                ],
            }
        ]

        requested_urls = [
            call.args[1] for call in script_session.request.call_args_list
        ] + [call.args[0] for call in script_session.get.call_args_list]
        post_urls = [call.args[0] for call in script_session.post.call_args_list]

        membership_calls = [
            call
            for call in script_session.request.call_args_list
            if "/transitiveMemberOf/microsoft.graph.group" in call.args[1]
        ]
        assert len(membership_calls) == 1
        assert membership_calls[0].kwargs["headers"] == {
            "ConsistencyLevel": "eventual"
        }
        assert "$select" in membership_calls[0].kwargs["params"]
        assert not any(
            url.rstrip("/").endswith("/v1.0/groups") for url in requested_urls
        )
        assert not any("/getMemberGroups" in url for url in post_urls)

    def test_list_groups_via_username_param(
        self,
        product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test listing groups when username is provided as action parameter."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        mock_siemplify.target_entities = []
        _set_default_params(action_params, **{"User Name": USER_EMAIL})

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        assert USER_EMAIL in action_output.output_message
        assert len(json_results.json_results[0]["EntityResult"]) == 1

    def test_list_groups_no_groups_found(
        self,
        _product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test when user has no group memberships."""
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is False
        assert "No groups were found" in action_output.output_message

    def test_list_groups_api_error(
        self,
        product: AzureADProduct,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test that a global API failure surfaces as FAILED status."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(action_params)

        with product.fail_all_requests():
            main()

        assert action_output.status == EXECUTION_STATE_FAILED
        assert action_output.result_value is False

    def test_list_groups_invalid_limit(
        self,
        _product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test that a non-positive limit raises FAILED."""
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(action_params, **{"Max Records To Return": 0})

        main()

        assert action_output.status == EXECUTION_STATE_FAILED
        assert action_output.result_value is False
        assert "Positive number" in action_output.output_message

    def test_list_groups_detailed_information(
        self,
        product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test that detailed group information includes raw group data."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(
            action_params, **{"Return Detailed Groups Information": True}
        )

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        entity_groups = json_results.json_results[0]["EntityResult"]
        assert len(entity_groups) == 1
        assert entity_groups[0]["id"] == GROUP_ID_1
        assert entity_groups[0]["mailNickname"] == "secteam"
        assert entity_groups[0]["securityEnabled"] is True
        mock_siemplify.result.add_data_table.assert_called_once()
        _, table_csv = mock_siemplify.result.add_data_table.call_args.args
        assert "Security Enabled" in table_csv[0]
        assert "Mail Nickname" in table_csv[0]

    def test_list_groups_only_security_enabled(
        self,
        product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test filtering to only security-enabled groups."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_group(GROUP_ID_2, _GROUP_2)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1, GROUP_ID_2])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(
            action_params, **{"Return Only Security Enabled Groups": True}
        )

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        assert json_results.json_results == [
            {
                "Entity": USER_EMAIL,
                "EntityResult": [
                    {"id": GROUP_ID_1, "displayName": "Security Team"}
                ],
            }
        ]

    @pytest.mark.parametrize(
        ("filter_key", "filter_logic", "filter_value", "expected_ids"),
        [
            ("Group Display Name", "Equal", "Security Team", [GROUP_ID_1]),
            ("Group Display Name", "Contains", "Engineer", [GROUP_ID_2]),
            ("Group Description", "Equal", "Engineering group", [GROUP_ID_2]),
            ("Group Description", "Contains", "Security", [GROUP_ID_1]),
        ],
    )
    def test_list_groups_filtering(
        self,
        product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
        filter_key: str,
        filter_logic: str,
        filter_value: str,
        expected_ids: list[str],
    ) -> None:
        """Test displayName and description filtering with Equal and Contains logic."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_group(GROUP_ID_2, _GROUP_2)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1, GROUP_ID_2])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(
            action_params,
            **{
                "Filter Key": filter_key,
                "Filter Logic": filter_logic,
                "Filter Value": filter_value,
            },
        )

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        returned_ids = [
            g["id"] for g in json_results.json_results[0]["EntityResult"]
        ]
        assert returned_ids == expected_ids

    def test_list_groups_respects_limit_and_stops_early(
        self,
        product: AzureADProduct,
        script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test that limit caps results and stops pagination without extra requests."""
        group_ids = []
        for idx in range(10):
            gid = f"grp-{idx}"
            group_ids.append(gid)
            product.add_group(
                gid,
                {
                    "id": gid,
                    "displayName": f"Group {idx}",
                    "description": f"Desc {idx}",
                    "securityEnabled": True,
                },
            )
        product.add_user_group_membership(USER_EMAIL, group_ids)
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(action_params, **{"Max Records To Return": 3})

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        entity_groups = json_results.json_results[0]["EntityResult"]
        assert [g["id"] for g in entity_groups] == ["grp-0", "grp-1", "grp-2"]

        membership_calls = [
            call
            for call in script_session.request.call_args_list
            if "/transitiveMemberOf/microsoft.graph.group" in call.args[1]
        ]
        assert len(membership_calls) == 1

    def test_list_groups_paginates_for_client_filter_match_on_later_page(
        self,
        product: AzureADProduct,
        script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test that client-side filtering continues across nextLink pages."""
        monkeypatch.setattr(manager_module, "MAX_PAGE_SIZE", 100)
        group_ids = []
        for idx in range(120):
            gid = f"grp-{idx}"
            group_ids.append(gid)
            product.add_group(
                gid,
                {
                    "id": gid,
                    "displayName": "Target VIP Group" if idx == 115 else f"Group {idx}",
                    "description": f"Desc {idx}",
                    "securityEnabled": True,
                },
            )
        product.add_user_group_membership(USER_EMAIL, group_ids)
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(
            action_params,
            **{
                "Filter Key": "Group Display Name",
                "Filter Logic": "Equal",
                "Filter Value": "Target VIP Group",
                "Max Records To Return": 5,
            },
        )

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        assert json_results.json_results == [
            {
                "Entity": USER_EMAIL,
                "EntityResult": [
                    {"id": "grp-115", "displayName": "Target VIP Group"}
                ],
            }
        ]
        membership_calls = [
            call
            for call in script_session.request.call_args_list
            if "/transitiveMemberOf/microsoft.graph.group" in call.args[1]
        ]
        assert len(membership_calls) == 2

    def test_list_groups_partial_failure_when_user_not_found(
        self,
        product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test partial success when one user exists and another returns 404."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        product.mark_user_not_found(MISSING_USER_EMAIL)
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER),
            MockSiemplifyEntity(
                identifier=MISSING_USER_EMAIL, entity_type=EntityTypes.USER
            ),
        ]
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        assert USER_EMAIL in action_output.output_message
        assert MISSING_USER_EMAIL in action_output.output_message
        assert "were not found" in action_output.output_message
        assert len(json_results.json_results) == 1
        assert json_results.json_results[0]["Entity"] == USER_EMAIL

    def test_list_groups_empty_filter_value_appends_warning(
        self,
        product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test warning message when Filter Key is selected without Filter Value."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(
            action_params,
            **{
                "Filter Key": "Group Display Name",
                "Filter Logic": "Equal",
                "Filter Value": None,
            },
        )

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        assert 'parameter "Filter Value" has an empty value' in action_output.output_message
        assert len(json_results.json_results[0]["EntityResult"]) == 1

    def test_list_groups_select_one_with_filter_logic_fails(
        self,
        _product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test validation error when Filter Logic is set while Filter Key is Select One."""
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(
            action_params,
            **{
                "Filter Key": "Select One",
                "Filter Logic": "Equal",
                "Filter Value": "Security",
            },
        )

        main()

        assert action_output.status == EXECUTION_STATE_FAILED
        assert action_output.result_value is False
        assert 'Filter Key' in action_output.output_message

    def test_list_groups_execution_deadline_timeout(
        self,
        product: AzureADProduct,
        script_session: AzureADSession,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test that action exits cleanly with TIMEDOUT when execution deadline passes."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        mock_siemplify.execution_deadline_unix_time_ms = 0
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_TIMEDOUT
        assert action_output.result_value is False
        assert "timed out" in action_output.output_message.lower()
        assert USER_EMAIL in action_output.output_message
        assert "No groups were found" not in action_output.output_message
        membership_calls = [
            call
            for call in script_session.request.call_args_list
            if "/transitiveMemberOf/microsoft.graph.group" in call.args[1]
        ]
        assert not membership_calls

    def test_list_groups_execution_deadline_timeout_after_partial_success(
        self,
        product: AzureADProduct,
        script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test timeout after one user succeeds reports both results and skipped users."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_group(GROUP_ID_2, _GROUP_2)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        product.add_user_group_membership(SECOND_USER_EMAIL, [GROUP_ID_2])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER),
            MockSiemplifyEntity(
                identifier=SECOND_USER_EMAIL, entity_type=EntityTypes.USER
            ),
        ]
        mock_siemplify.execution_deadline_unix_time_ms = 1500
        timestamps = iter([1000, 2000])
        monkeypatch.setattr(ListUsersGroupsMembership, "unix_now", lambda: next(timestamps))
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_TIMEDOUT
        assert action_output.result_value is True
        assert "Successfully found groups" in action_output.output_message
        assert USER_EMAIL in action_output.output_message
        assert "timed out" in action_output.output_message.lower()
        assert SECOND_USER_EMAIL in action_output.output_message
        assert "No groups were found" not in action_output.output_message
        assert json_results.json_results == [
            {
                "Entity": USER_EMAIL,
                "EntityResult": [
                    {"id": GROUP_ID_1, "displayName": "Security Team"}
                ],
            }
        ]
        membership_calls = [
            call
            for call in script_session.request.call_args_list
            if "/transitiveMemberOf/microsoft.graph.group" in call.args[1]
        ]
        assert len(membership_calls) == 1

    def test_list_groups_execution_deadline_timeout_after_failed_entity(
        self,
        product: AzureADProduct,
        script_session: AzureADSession,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test timeout after a failed user preserves failure and timeout messages."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        product.mark_user_not_found(MISSING_USER_EMAIL)
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(
                identifier=MISSING_USER_EMAIL, entity_type=EntityTypes.USER
            ),
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER),
        ]
        mock_siemplify.execution_deadline_unix_time_ms = 1500
        timestamps = iter([1000, 2000])
        monkeypatch.setattr(ListUsersGroupsMembership, "unix_now", lambda: next(timestamps))
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_TIMEDOUT
        assert action_output.result_value is False
        assert not action_output.output_message.startswith("\n")
        assert MISSING_USER_EMAIL in action_output.output_message
        assert "were not found" in action_output.output_message
        assert "timed out" in action_output.output_message.lower()
        assert USER_EMAIL in action_output.output_message
        assert "No groups were found" not in action_output.output_message
        membership_calls = [
            call
            for call in script_session.request.call_args_list
            if "/transitiveMemberOf/microsoft.graph.group" in call.args[1]
        ]
        assert len(membership_calls) == 1

    def test_list_groups_http_timeout_reports_entity_failure_not_no_groups(
        self,
        _product: AzureADProduct,
        script_session: AzureADSession,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test that a request timeout is reported as an entity failure, not 'No groups were found'."""
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        script_session.request.side_effect = requests.ReadTimeout(
            "HTTPSConnectionPool: Read timed out. (read timeout=60)"
        )
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is False
        assert "Failed to retrieve groups" in action_output.output_message
        assert f"{USER_EMAIL}: Request timed out." in action_output.output_message
        assert "No groups were found" not in action_output.output_message
        assert "were not found" not in action_output.output_message

    def test_list_groups_http_timeout_after_partial_success(
        self,
        product: AzureADProduct,
        script_session: AzureADSession,
        action_output: LegacyActionOutput,
        json_results: LegacyJsonResults,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test per-user HTTP timeout with another succeeding user completes with partial success."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(
                identifier=SECOND_USER_EMAIL, entity_type=EntityTypes.USER
            ),
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER),
        ]

        def _request_side_effect(method: str, url: str, **kwargs: Any) -> MockResponse:
            if SECOND_USER_EMAIL.replace("@", "%40") in url or SECOND_USER_EMAIL in url:
                raise requests.ReadTimeout("Read timed out. (read timeout=60)")
            return AzureADSession.request(script_session, method, url, **kwargs)

        script_session.request.side_effect = _request_side_effect
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is True
        assert "Successfully found groups" in action_output.output_message
        assert USER_EMAIL in action_output.output_message
        assert "timed out" in action_output.output_message.lower()
        assert SECOND_USER_EMAIL in action_output.output_message
        assert "were not found" not in action_output.output_message
        assert len(json_results.json_results) == 1
        assert json_results.json_results[0]["Entity"] == USER_EMAIL

    def test_list_groups_graph_500_reports_failure_not_not_found(
        self,
        _product: AzureADProduct,
        script_session: AzureADSession,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test that a Graph 500 error completes with a failure message instead of 'not found' or 'No groups were found'."""
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        script_session.request.return_value = MockResponse(
            {"error": {"code": "InternalServerError", "message": "Backend unavailable"}},
            500,
        )
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is False
        assert "Failed to retrieve groups" in action_output.output_message
        assert USER_EMAIL in action_output.output_message
        assert "No groups were found" not in action_output.output_message
        assert "were not found" not in action_output.output_message

    def test_list_groups_mid_pagination_deadline_reports_timedout(
        self,
        product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test that hitting execution deadline mid-pagination reports TIMEDOUT, not success."""
        group_ids = []
        for idx in range(120):
            gid = f"grp-{idx}"
            group_ids.append(gid)
            product.add_group(
                gid,
                {
                    "id": gid,
                    "displayName": "Target VIP Group" if idx == 115 else f"Group {idx}",
                    "description": f"Desc {idx}",
                    "securityEnabled": True,
                },
            )
        product.add_user_group_membership(USER_EMAIL, group_ids)
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER),
            MockSiemplifyEntity(
                identifier=SECOND_USER_EMAIL, entity_type=EntityTypes.USER
            ),
        ]
        mock_siemplify.execution_deadline_unix_time_ms = 1500
        monkeypatch.setattr(ListUsersGroupsMembership, "unix_now", lambda: 1000)
        monkeypatch.setattr(manager_module, "unix_now", lambda: 2000)
        monkeypatch.setattr(manager_module, "MAX_PAGE_SIZE", 100)
        _set_default_params(
            action_params,
            **{
                "Filter Key": "Group Display Name",
                "Filter Logic": "Equal",
                "Filter Value": "Target VIP Group",
                "Max Records To Return": 5,
            },
        )

        main()

        assert action_output.status == EXECUTION_STATE_TIMEDOUT
        assert action_output.result_value is False
        assert "timed out" in action_output.output_message.lower()
        assert USER_EMAIL in action_output.output_message
        assert SECOND_USER_EMAIL in action_output.output_message
        assert "No groups were found" not in action_output.output_message
        assert "Successfully found groups" not in action_output.output_message

    def test_list_groups_pagination_limit_reports_failure_not_partial_success(
        self,
        product: AzureADProduct,
        _script_session: AzureADSession,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test that hitting MAX_PAGINATION_PAGES reports a failure message instead of silent partial success."""
        group_ids = []
        for idx in range(120):
            gid = f"grp-{idx}"
            group_ids.append(gid)
            product.add_group(
                gid,
                {
                    "id": gid,
                    "displayName": "VIP Group" if idx in (0, 115) else f"Group {idx}",
                    "description": f"Desc {idx}",
                    "securityEnabled": True,
                },
            )
        product.add_user_group_membership(USER_EMAIL, group_ids)
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        monkeypatch.setattr(manager_module, "MAX_PAGINATION_PAGES", 1)
        monkeypatch.setattr(manager_module, "MAX_PAGE_SIZE", 100)
        _set_default_params(
            action_params,
            **{
                "Filter Key": "Group Display Name",
                "Filter Logic": "Equal",
                "Filter Value": "VIP Group",
                "Max Records To Return": 5,
            },
        )

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert action_output.result_value is False
        assert "Failed to retrieve groups" in action_output.output_message
        assert "maximum pagination page limit (1)" in action_output.output_message
        assert "Successfully found groups" not in action_output.output_message
        assert "No groups were found" not in action_output.output_message

    def test_list_groups_requests_use_default_request_timeout(
        self,
        product: AzureADProduct,
        script_session: AzureADSession,
        action_output: LegacyActionOutput,
        mock_siemplify: MagicMock,
        action_params: dict[str, Any],
    ) -> None:
        """Test that the action opts in to the HTTP request timeout."""
        product.add_group(GROUP_ID_1, _GROUP_1)
        product.add_user_group_membership(USER_EMAIL, [GROUP_ID_1])
        mock_siemplify.target_entities = [
            MockSiemplifyEntity(identifier=USER_EMAIL, entity_type=EntityTypes.USER)
        ]
        _set_default_params(action_params)

        main()

        assert action_output.status == EXECUTION_STATE_COMPLETED
        assert script_session.request.call_args_list
        for call in script_session.request.call_args_list:
            assert call.kwargs["timeout"] == DEFAULT_REQUEST_TIMEOUT
