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

import pathlib
from typing import TYPE_CHECKING

import pytest
from integration_testing.common import get_def_file_content
from integration_testing.requests.response import MockResponse
from integration_testing.set_meta import set_metadata
from soar_sdk.SiemplifyDataModel import DomainEntityInfo, EntityTypes
from TIPCommon.base.action import ExecutionState
from TIPCommon.base.data_models import ActionOutput
from TIPCommon.smp_time import unix_now

from g_suite.actions.RevokeUserSessions import (
    NO_USERS_FOUND_MESSAGE,
    NOT_FOUND_MESSAGE,
    SKIPPED_ENTITIES_MESSAGE,
    SUCCESS_MESSAGE,
    RevokeUserSessions,
)
from g_suite.core import consts
from g_suite.core.exceptions import (
    GSuiteEntityExistsException,
    GSuiteManagerError,
    GSuiteNotFoundException,
    GSuiteValidationException,
)
from g_suite.core.GSuiteManager import GSuiteManager
from g_suite.tests.common import CONFIG

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput
    from TIPCommon.types import SingleJson

    from g_suite.tests.core.product import Product
    from g_suite.tests.core.session import ApiSession

ERROR_MESSAGE = (
    f"Error executing action \"{consts.REVOKE_USER_SESSIONS_SCRIPT_NAME}\"\nReason: "
)
NO_CREDS_OUTPUT_MESSAGE = (
    f"{ERROR_MESSAGE}No service account, workload identity "
    "email were provided, or missing mandatory fields for service account"
)
CONFIG_WITHOUT_CREDS = CONFIG.copy()
CONFIG_WITHOUT_CREDS["Workload Identity Email"] = None

ACTION_CONFIG_PATH: pathlib.Path = pathlib.Path(__file__).parent / "config.json"
ACTION_CONFIG: SingleJson = get_def_file_content(ACTION_CONFIG_PATH)

ACTION_CONFIG_WITH_VALID_INVALID = ACTION_CONFIG.copy()
ACTION_CONFIG_WITH_VALID_INVALID["User Email Addresses"] = (
    "invalid@domain.com,user@domain.com"
)

ACTION_CONFIG_WITH_INVALID = ACTION_CONFIG.copy()
ACTION_CONFIG_WITH_INVALID["User Email Addresses"] = "invalid@domain.com"

NOT_FOUND_EMAIL = "invalid@domain.com"
ADMIN_EMAIL = "admin@domain.com"
USER1_EMAIL = "user1@domain.com"
USER1_UPPER_EMAIL = "USER1@DOMAIN.COM"
BAD_REQUEST_EMAIL = "badreq@domain.com"
NON_JSON_BAD_REQUEST_EMAIL = "badhtml@domain.com"
SERVER_ERROR_EMAIL = "servererr@domain.com"
BARE_USERNAME = "ADMIN"
BARE_USERNAME_LOWER = "admin"
NON_USER_IP = "1.2.3.4"
MALFORMED_EMAIL_PARAM = "not-an-email"

ACTION_CONFIG_WITH_SINGLE_VALID = ACTION_CONFIG.copy()
ACTION_CONFIG_WITH_SINGLE_VALID["User Email Addresses"] = ADMIN_EMAIL

ACTION_CONFIG_WITH_USER1 = ACTION_CONFIG.copy()
ACTION_CONFIG_WITH_USER1["User Email Addresses"] = USER1_EMAIL

ACTION_CONFIG_WITH_MALFORMED_PARAM = ACTION_CONFIG.copy()
ACTION_CONFIG_WITH_MALFORMED_PARAM["User Email Addresses"] = MALFORMED_EMAIL_PARAM

ACTION_CONFIG_WITH_EMPTY_CSV_SEGMENTS = ACTION_CONFIG.copy()
ACTION_CONFIG_WITH_EMPTY_CSV_SEGMENTS["User Email Addresses"] = f"  {USER1_EMAIL} , , {USER1_UPPER_EMAIL}  "

ACTION_CONFIG_WITH_VALID_AND_BAD_REQUEST = ACTION_CONFIG.copy()
ACTION_CONFIG_WITH_VALID_AND_BAD_REQUEST["User Email Addresses"] = f"{BAD_REQUEST_EMAIL},{USER1_EMAIL}"

ACTION_CONFIG_WITH_VALID_AND_NON_JSON_BAD_REQUEST = ACTION_CONFIG.copy()
ACTION_CONFIG_WITH_VALID_AND_NON_JSON_BAD_REQUEST["User Email Addresses"] = (
    f"{NON_JSON_BAD_REQUEST_EMAIL},{USER1_EMAIL}"
)

ACTION_CONFIG_WITH_BAD_REQUEST_ONLY = ACTION_CONFIG.copy()
ACTION_CONFIG_WITH_BAD_REQUEST_ONLY["User Email Addresses"] = BAD_REQUEST_EMAIL

ACTION_CONFIG_WITH_SERVER_ERROR_ONLY = ACTION_CONFIG.copy()
ACTION_CONFIG_WITH_SERVER_ERROR_ONLY["User Email Addresses"] = SERVER_ERROR_EMAIL


def _make_entity(identifier: str, entity_type: str = EntityTypes.USER) -> DomainEntityInfo:
    return DomainEntityInfo(
        identifier=identifier,
        additional_properties={"Environment": "Default Environment"},
        alert_identifier="test-alert",
        case_identifier=1,
        creation_time=unix_now(),
        modification_time=unix_now(),
        entity_type=entity_type,
        is_pivot=False,
        is_artifact=False,
        is_enriched=True,
        is_internal=True,
        is_suspicious=True,
        is_vulnerable=False,
    )


class TestAuth:

    @set_metadata(
        integration_config=CONFIG_WITHOUT_CREDS
    )
    def test_without_creds(
            self,
            script_session: ApiSession,
            action_output: MockActionOutput,
    ) -> None:
        RevokeUserSessions().run()

        assert len(script_session.request_history) >= 0
        assert action_output.results == ActionOutput(
            output_message=NO_CREDS_OUTPUT_MESSAGE,
            result_value=False,
            execution_state=ExecutionState.FAILED,
            json_output=None,
        )


class TestValid:
    @set_metadata(
        integration_config=CONFIG,
        parameters=ACTION_CONFIG,
    )
    def test_no_users(
            self,
            script_session: ApiSession,
            action_output: MockActionOutput,
    ) -> None:
        RevokeUserSessions().run()

        assert len(script_session.request_history) >= 1
        assert action_output.results.output_message == NO_USERS_FOUND_MESSAGE
        assert action_output.results.result_value is False
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.json_output is None

    @set_metadata(
        integration_config=CONFIG,
        parameters=ACTION_CONFIG_WITH_VALID_INVALID,
    )
    def test_valid_invalid_users(
            self,
            script_session: ApiSession,
            product: Product,
            action_output: MockActionOutput,
    ) -> None:
        username_ = "user@domain.com"
        product.add_user(username_)
        RevokeUserSessions().run()

        assert len(script_session.request_history) >= 3
        assert action_output.results.output_message == (
            SUCCESS_MESSAGE.format(username_) +
            NOT_FOUND_MESSAGE.format("invalid@domain.com")
        )
        assert action_output.results.result_value is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.json_output is not None
        assert product.get_user(username_).is_logged_in is False

    @set_metadata(
        integration_config=CONFIG,
        parameters=ACTION_CONFIG_WITH_INVALID,
        entities=[
            DomainEntityInfo(
                identifier="user1@domain.com",
                additional_properties={"Environment": "Default Environment"},
                alert_identifier="test-alert",
                case_identifier=1,
                creation_time=unix_now(),
                modification_time=unix_now(),
                entity_type="UserUniqname",
                is_pivot=False,
                is_artifact=False,
                is_enriched=True,
                is_internal=True,
                is_suspicious=True,
                is_vulnerable=False,
            )
        ],
    )
    def test_valid_invalid_users_with_entity(
            self,
            script_session: ApiSession,
            product: Product,
            action_output: MockActionOutput,
    ) -> None:
        username_ = "user1@domain.com"
        product.add_user(username_)
        RevokeUserSessions().run()

        assert len(script_session.request_history) >= 4
        assert action_output.results.output_message == (
            SUCCESS_MESSAGE.format(username_) +
            NOT_FOUND_MESSAGE.format("invalid@domain.com")
        )
        assert action_output.results.result_value is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.json_output is not None

    @set_metadata(
        integration_config=CONFIG,
        parameters=ACTION_CONFIG_WITH_SINGLE_VALID,
        entities=[_make_entity(BARE_USERNAME)],
    )
    def test_invalid_entity_falls_back_to_valid_email_param(
        self,
        script_session: ApiSession,
        product: Product,
        action_output: MockActionOutput,
    ) -> None:
        product.add_user(ADMIN_EMAIL)
        RevokeUserSessions().run()

        assert len(script_session.request_history) >= 2
        assert action_output.results.output_message == (
            SUCCESS_MESSAGE.format(ADMIN_EMAIL)
            + SKIPPED_ENTITIES_MESSAGE.format(BARE_USERNAME)
        )
        assert action_output.results.result_value is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert product.get_user(ADMIN_EMAIL).is_logged_in is False

    @set_metadata(
        integration_config=CONFIG,
        parameters=ACTION_CONFIG,
        entities=[
            _make_entity(BARE_USERNAME),
            _make_entity(USER1_EMAIL),
        ],
    )
    def test_mixed_valid_and_invalid_entities_skips_invalid(
        self,
        script_session: ApiSession,
        product: Product,
        action_output: MockActionOutput,
    ) -> None:
        product.add_user(USER1_EMAIL)
        RevokeUserSessions().run()

        assert len(script_session.request_history) >= 2
        assert action_output.results.output_message == (
            SUCCESS_MESSAGE.format(USER1_EMAIL)
            + SKIPPED_ENTITIES_MESSAGE.format(BARE_USERNAME)
        )
        assert action_output.results.result_value is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert product.get_user(USER1_EMAIL).is_logged_in is False

    @set_metadata(
        integration_config=CONFIG,
        parameters=ACTION_CONFIG,
        entities=[
            _make_entity(USER1_UPPER_EMAIL),
            _make_entity(BARE_USERNAME),
        ],
    )
    def test_uppercase_email_and_bare_username_entities(
        self,
        script_session: ApiSession,
        product: Product,
        action_output: MockActionOutput,
    ) -> None:
        product.add_user(USER1_EMAIL)
        RevokeUserSessions().run()

        assert len(script_session.request_history) >= 2
        assert action_output.results.output_message == (
            SUCCESS_MESSAGE.format(USER1_EMAIL)
            + SKIPPED_ENTITIES_MESSAGE.format(BARE_USERNAME)
        )
        assert action_output.results.result_value is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert product.get_user(USER1_EMAIL).is_logged_in is False

    @set_metadata(
        integration_config=CONFIG,
        parameters=ACTION_CONFIG_WITH_USER1,
        entities=[_make_entity(USER1_UPPER_EMAIL)],
    )
    def test_same_email_different_case_entity_and_param_deduplicated(
        self,
        script_session: ApiSession,
        product: Product,
        action_output: MockActionOutput,
    ) -> None:
        product.add_user(USER1_EMAIL)
        RevokeUserSessions().run()

        sign_out_calls = [record for record in script_session.request_history if "signOut" in str(record.request.url)]
        assert len(sign_out_calls) == 1
        assert action_output.results.output_message == SUCCESS_MESSAGE.format(USER1_EMAIL)
        assert action_output.results.result_value is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.json_output is not None
        assert action_output.results.json_output.json_result == [
            {"Entity": USER1_EMAIL, "EntityResult": {"Status": "done"}}
        ]
        assert product.get_user(USER1_EMAIL).is_logged_in is False

    @set_metadata(integration_config=CONFIG, parameters=ACTION_CONFIG, entities=[_make_entity(BARE_USERNAME)])
    def test_invalid_entity_without_email_param_fails(
        self,
        action_output: MockActionOutput,
    ) -> None:
        RevokeUserSessions().run()

        assert action_output.results.result_value is False
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "Invalid email address" in action_output.results.output_message

    @set_metadata(
        integration_config=CONFIG,
        parameters=ACTION_CONFIG_WITH_MALFORMED_PARAM,
        entities=[_make_entity(USER1_EMAIL)],
    )
    def test_invalid_email_param_fails(
        self,
        action_output: MockActionOutput,
    ) -> None:
        RevokeUserSessions().run()

        assert action_output.results.result_value is False
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "Invalid email address" in action_output.results.output_message

    @set_metadata(
        integration_config=CONFIG,
        parameters=ACTION_CONFIG_WITH_INVALID,
        entities=[_make_entity(BARE_USERNAME)],
    )
    def test_invalid_entity_with_not_found_email_param(
        self,
        action_output: MockActionOutput,
    ) -> None:
        RevokeUserSessions().run()

        assert action_output.results.result_value is False
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == (
            f"{NO_USERS_FOUND_MESSAGE}\n"
            f"{SKIPPED_ENTITIES_MESSAGE.format(BARE_USERNAME)}"
        )

    @set_metadata(
        integration_config=CONFIG,
        parameters=ACTION_CONFIG_WITH_INVALID,
        entities=[
            _make_entity(USER1_EMAIL),
            _make_entity(BARE_USERNAME),
            _make_entity(BARE_USERNAME_LOWER),
            _make_entity(NON_USER_IP, entity_type=EntityTypes.ADDRESS),
        ],
    )
    def test_valid_not_found_and_duplicate_skipped_entities(
        self,
        product: Product,
        action_output: MockActionOutput,
    ) -> None:
        product.add_user(USER1_EMAIL)
        RevokeUserSessions().run()

        assert action_output.results.result_value is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == (
            f"{SUCCESS_MESSAGE.format(USER1_EMAIL)}"
            f"{NOT_FOUND_MESSAGE.format(NOT_FOUND_EMAIL)}\n"
            f"{SKIPPED_ENTITIES_MESSAGE.format(BARE_USERNAME)}"
        )
        assert product.get_user(USER1_EMAIL).is_logged_in is False

    @set_metadata(integration_config=CONFIG, parameters=ACTION_CONFIG_WITH_VALID_AND_BAD_REQUEST)
    def test_validation_exception_400_does_not_abort_remaining_users(
        self,
        product: Product,
        action_output: MockActionOutput,
    ) -> None:
        product.add_user(USER1_EMAIL)
        product.add_bad_request_user(BAD_REQUEST_EMAIL)
        RevokeUserSessions().run()

        assert action_output.results.result_value is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == (
            SUCCESS_MESSAGE.format(USER1_EMAIL)
            + NOT_FOUND_MESSAGE.format(BAD_REQUEST_EMAIL)
        )
        assert product.get_user(USER1_EMAIL).is_logged_in is False
        assert action_output.results.json_output is not None
        results_by_entity = {
            item["Entity"]: item["EntityResult"]
            for item in action_output.results.json_output.json_result
        }
        assert results_by_entity[USER1_EMAIL] == {"Status": "done"}
        assert results_by_entity[BAD_REQUEST_EMAIL]["Status"] == "failed"
        assert "Invalid Input" in results_by_entity[BAD_REQUEST_EMAIL]["ErrorMessage"]

    @set_metadata(integration_config=CONFIG, parameters=ACTION_CONFIG_WITH_BAD_REQUEST_ONLY)
    def test_validation_exception_400_only_user(
        self,
        product: Product,
        action_output: MockActionOutput,
    ) -> None:
        product.add_bad_request_user(BAD_REQUEST_EMAIL)
        RevokeUserSessions().run()

        assert action_output.results.result_value is False
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == NOT_FOUND_MESSAGE.format(BAD_REQUEST_EMAIL)
        assert action_output.results.json_output is not None
        assert len(action_output.results.json_output.json_result) == 1
        assert action_output.results.json_output.json_result[0]["EntityResult"]["Status"] == "failed"

    @set_metadata(integration_config=CONFIG, parameters=ACTION_CONFIG_WITH_SERVER_ERROR_ONLY)
    def test_server_error_500_fails_action(
        self,
        product: Product,
        action_output: MockActionOutput,
    ) -> None:
        product.add_server_error_user(SERVER_ERROR_EMAIL)
        RevokeUserSessions().run()

        assert action_output.results.result_value is False
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert f"Unable to sign out user {SERVER_ERROR_EMAIL}" in action_output.results.output_message

    @set_metadata(integration_config=CONFIG, parameters=ACTION_CONFIG_WITH_EMPTY_CSV_SEGMENTS)
    def test_empty_csv_segments_in_email_param_ignored(
        self,
        script_session: ApiSession,
        product: Product,
        action_output: MockActionOutput,
    ) -> None:
        product.add_user(USER1_EMAIL)
        RevokeUserSessions().run()

        sign_out_calls = [record for record in script_session.request_history if "signOut" in str(record.request.url)]
        assert len(sign_out_calls) == 1
        assert action_output.results.result_value is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == SUCCESS_MESSAGE.format(USER1_EMAIL)
        assert product.get_user(USER1_EMAIL).is_logged_in is False

    @set_metadata(integration_config=CONFIG, parameters=ACTION_CONFIG_WITH_VALID_AND_NON_JSON_BAD_REQUEST)
    def test_non_json_400_handled_without_aborting_remaining_users(
        self,
        product: Product,
        action_output: MockActionOutput,
    ) -> None:
        product.add_user(USER1_EMAIL)
        product.add_non_json_bad_request_user(NON_JSON_BAD_REQUEST_EMAIL)
        RevokeUserSessions().run()

        assert action_output.results.result_value is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == (
            SUCCESS_MESSAGE.format(USER1_EMAIL) + NOT_FOUND_MESSAGE.format(NON_JSON_BAD_REQUEST_EMAIL)
        )
        assert product.get_user(USER1_EMAIL).is_logged_in is False
        assert action_output.results.json_output is not None
        results_by_entity = {
            item["Entity"]: item["EntityResult"]
            for item in action_output.results.json_output.json_result
        }
        assert results_by_entity[USER1_EMAIL] == {"Status": "done"}
        assert results_by_entity[NON_JSON_BAD_REQUEST_EMAIL]["Status"] == "failed"
        assert "<html>400 Bad Request</html>" in results_by_entity[NON_JSON_BAD_REQUEST_EMAIL]["ErrorMessage"]

    @pytest.mark.parametrize(
        ("status_code", "expected_exception"),
        [
            (400, GSuiteValidationException),
            (404, GSuiteNotFoundException),
            (409, GSuiteEntityExistsException),
            (500, GSuiteManagerError),
        ],
    )
    def test_validate_response_handles_non_json_error_bodies(
        self,
        status_code: int,
        expected_exception: type[Exception],
    ) -> None:
        response = MockResponse(status_code=status_code, content="<html>Gateway Error</html>")
        with pytest.raises(expected_exception, match="Gateway Error"):
            GSuiteManager.validate_response(response, error_msg="Request failed")
