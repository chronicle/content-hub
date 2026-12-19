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

"""End-to-end mocked action tests for all Keycloak playbook actions."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from integration_testing.common import create_entity
from integration_testing.requests.response import MockResponse
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import EntityTypesEnum, ExecutionState

from ...actions import (
    disable_user_account,
    enable_user_account,
    execute_user_actions_email,
    get_group_membership,
    get_realms,
    get_user_events,
    get_user_metadata,
    get_user_roles,
    list_user_sessions,
    remove_user_from_group,
    revoke_user_sessions,
)
from ..common import CONFIG_PATH

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput
    from integration_testing.requests.session import MockSession

    from ..core.product import KeycloakProduct


@pytest.mark.usefixtures("script_session")
class TestGetRealms:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Brief Representation": "true", "Max Realms To Return": "50"},
    )
    def test_get_realms_success(self, action_output: MockActionOutput) -> None:
        get_realms.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert "Successfully returned 2 realm(s) from Keycloak." in action_output.results.output_message
        assert action_output.results.json_output is not None
        assert len(action_output.results.json_output.json_result) == 2

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Max Realms To Return": "0"},
    )
    def test_get_realms_invalid_limit_fails(self, action_output: MockActionOutput) -> None:
        get_realms.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert 'Error executing action "Get Realms". Reason:' in action_output.results.output_message


@pytest.mark.usefixtures("script_session")
class TestGetUserMetadata:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "missing_user", "Enrich Entities": "true"},
        entities=[create_entity("alice", EntityTypesEnum.USER)],
    )
    def test_get_user_metadata_enriches_and_reports_partial_failure(
        self,
        sdk_session: MockSession,
        action_output: MockActionOutput,
    ) -> None:
        sdk_session.routes["POST"]["/api/external/v1/sdk/UpdateEntities"] = lambda _: MockResponse(
            content="",
            status_code=200,
        )
        get_user_metadata.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert "Successfully enriched the following entities using Keycloak: ALICE." in (
            action_output.results.output_message
        )
        assert "missing_user" in action_output.results.output_message
        assert action_output.results.json_output is not None
        json_result = action_output.results.json_output.json_result
        assert json_result[0]["Entity"] == "ALICE"
        assert json_result[0]["EntityResult"]["username"] == "alice"
        assert len(sdk_session.request_history) == 1
        updated_payload = sdk_session.request_history[0].request.kwargs["json"]
        props = updated_payload[0]["additional_properties"]
        assert props["Keycloak_realm"] == "corp"
        assert props["Keycloak_username"] == "alice"
        assert props["Keycloak_attr_department"] == "Security"

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "alice", "Enrich Entities": "false"},
    )
    def test_get_user_metadata_fails_on_forbidden_api_error(
        self,
        keycloak_product: KeycloakProduct,
        action_output: MockActionOutput,
    ) -> None:
        keycloak_product.fail_api_status = 403

        get_user_metadata.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert 'Error executing action "Get User Metadata". Reason:' in action_output.results.output_message


@pytest.mark.usefixtures("script_session")
class TestGetGroupMembership:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "alice", "Max Groups To Return": "50"},
    )
    def test_get_group_membership_success(self, action_output: MockActionOutput) -> None:
        get_group_membership.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.json_output is not None
        assert len(action_output.results.json_output.json_result[0]["EntityResult"]) == 2

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "alice", "Max Groups To Return": "0"},
    )
    def test_get_group_membership_invalid_limit_fails(self, action_output: MockActionOutput) -> None:
        get_group_membership.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False


@pytest.mark.usefixtures("script_session")
class TestGetUserRoles:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "alice"},
    )
    def test_get_user_roles_normalizes_client_mappings(self, action_output: MockActionOutput) -> None:
        get_user_roles.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.json_output is not None
        result = action_output.results.json_output.json_result[0]["EntityResult"]
        assert result["realm_mappings"][0]["name"] == "offline_access"
        assert result["client_mappings"][0]["client"] == "realm-management"

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "missing_user"},
    )
    def test_get_user_roles_missing_user_returns_false(self, action_output: MockActionOutput) -> None:
        get_user_roles.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert "missing_user" in action_output.results.output_message


@pytest.mark.usefixtures("script_session")
class TestListUserSessions:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "alice", "Max Sessions To Return": "50"},
    )
    def test_list_user_sessions_normalizes_clients(self, action_output: MockActionOutput) -> None:
        list_user_sessions.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.json_output is not None
        sessions = action_output.results.json_output.json_result[0]["EntityResult"]
        assert len(sessions) == 1
        assert isinstance(sessions[0]["clients"], list)

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "alice", "Max Sessions To Return": "0"},
    )
    def test_list_user_sessions_invalid_limit_fails(self, action_output: MockActionOutput) -> None:
        list_user_sessions.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False


@pytest.mark.usefixtures("script_session")
class TestGetUserEvents:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={
            "User Identifiers": "alice",
            "Event Types": "LOGIN_ERROR",
            "Time Frame": "Custom",
            "Start Time": "2025-12-14T00:00:00Z",
            "End Time": "2025-12-14T23:59:59Z",
            "Max Events To Return": "50",
        },
    )
    def test_get_user_events_custom_window_and_type_filter(self, action_output: MockActionOutput) -> None:
        get_user_events.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.json_output is not None
        events = action_output.results.json_output.json_result[0]["EntityResult"]
        assert len(events) == 1
        assert events[0]["type"] == "LOGIN_ERROR"

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "alice", "Time Frame": "Custom", "Start Time": ""},
    )
    def test_get_user_events_missing_custom_start_time_fails(self, action_output: MockActionOutput) -> None:
        get_user_events.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False


@pytest.mark.usefixtures("script_session")
class TestAccountStateActions:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "alice"},
    )
    def test_disable_user_account_success(
        self,
        keycloak_product: KeycloakProduct,
        action_output: MockActionOutput,
    ) -> None:
        disable_user_account.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert keycloak_product.users_by_realm["corp"]["u-alice"]["enabled"] is False
        assert keycloak_product.users_by_realm["corp"]["u-alice"]["attributes"]["department"] == ["Security"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "alice, missing_user"},
    )
    def test_disable_user_account_partial_failure_returns_false(
        self,
        action_output: MockActionOutput,
    ) -> None:
        disable_user_account.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert "alice" in action_output.results.output_message
        assert "missing_user" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "bob"},
    )
    def test_enable_user_account_success(
        self,
        keycloak_product: KeycloakProduct,
        action_output: MockActionOutput,
    ) -> None:
        enable_user_account.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert keycloak_product.users_by_realm["corp"]["u-bob"]["enabled"] is True

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "missing_user"},
    )
    def test_enable_user_account_missing_user_returns_false(self, action_output: MockActionOutput) -> None:
        enable_user_account.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert "missing_user" in action_output.results.output_message


@pytest.mark.usefixtures("script_session")
class TestRevokeUserSessions:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "alice"},
    )
    def test_revoke_user_sessions_success(
        self,
        keycloak_product: KeycloakProduct,
        action_output: MockActionOutput,
    ) -> None:
        revoke_user_sessions.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert keycloak_product.logged_out_users == [("corp", "u-alice")]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"User Identifiers": "missing_user"},
    )
    def test_revoke_user_sessions_missing_user_returns_false(self, action_output: MockActionOutput) -> None:
        revoke_user_sessions.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert "missing_user" in action_output.results.output_message


@pytest.mark.usefixtures("script_session")
class TestRemoveUserFromGroup:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Group Name": "/Engineering/Admins", "User Identifiers": "alice"},
    )
    def test_remove_user_from_group_by_path(
        self,
        keycloak_product: KeycloakProduct,
        action_output: MockActionOutput,
    ) -> None:
        remove_user_from_group.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert keycloak_product.removed_groups == [("corp", "u-alice", "g-admins")]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Group Name": "   ", "User Identifiers": "alice"},
    )
    def test_remove_user_from_group_blank_name_fails(self, action_output: MockActionOutput) -> None:
        remove_user_from_group.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False


@pytest.mark.usefixtures("script_session")
class TestExecuteUserActionsEmail:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={
            "Required Actions": "UPDATE_PASSWORD, CONFIGURE_TOTP",
            "User Identifiers": "alice",
            "Lifespan Seconds": "3600",
            "Client ID": "account-console",
            "Redirect URI": "https://app.example.com",
        },
    )
    def test_execute_user_actions_email_success(
        self,
        keycloak_product: KeycloakProduct,
        action_output: MockActionOutput,
    ) -> None:
        execute_user_actions_email.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert len(keycloak_product.sent_emails) == 1
        sent = keycloak_product.sent_emails[0]
        assert sent["actions"] == ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]
        assert sent["params"] == {
            "lifespan": 3600,
            "client_id": "account-console",
            "redirect_uri": "https://app.example.com",
        }

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={
            "Required Actions": "UPDATE_PASSWORD",
            "User Identifiers": "alice",
            "Redirect URI": "https://app.example.com",
        },
    )
    def test_execute_user_actions_email_redirect_without_client_id_fails(
        self,
        action_output: MockActionOutput,
    ) -> None:
        execute_user_actions_email.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
