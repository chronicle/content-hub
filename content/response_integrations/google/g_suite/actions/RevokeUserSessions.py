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

from typing import TYPE_CHECKING

from soar_sdk.SiemplifyDataModel import EntityTypes
from TIPCommon.base.action import Action
from TIPCommon.extraction import extract_action_param
from TIPCommon.transformation import convert_dict_to_json_result_dict
from TIPCommon.validation import ParameterValidator

from ..core.action_init import create_api_client
from ..core.consts import REVOKE_USER_SESSIONS_SCRIPT_NAME
from ..core.exceptions import (
    GSuiteNotFoundException,
    GSuiteValidationException,
)
from ..core.GSuiteManager import GSuiteManager

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


SUPPORTED_ENTITIES = [EntityTypes.USER.casefold()]

USER_EMAIL_ADDRESSES_PARAM = "User Email Addresses"
ENTITIES_PARAM = "Entities"
STATUS_KEY = "Status"
ERROR_MESSAGE_KEY = "ErrorMessage"
STATUS_DONE = "done"
STATUS_NOT_FOUND = "not found"
STATUS_FAILED = "failed"

SUCCESS_MESSAGE = (
    "Successfully signed out the following users using Google Workspace: {}\n"
)
NOT_FOUND_MESSAGE = (
    "Action wasn’t able to sign out the following users using Google Workspace: {}"
)
NO_USERS_FOUND_MESSAGE = (
    "None of the provided users were found in Google Workspace."
)
SKIPPED_ENTITIES_MESSAGE = (
    "The following entities were skipped because they are not valid email"
    " addresses: {}"
)


class RevokeUserSessions(Action):
    """Action to revoke Google Workspace user sessions."""

    def __init__(self) -> None:
        super().__init__(REVOKE_USER_SESSIONS_SCRIPT_NAME)
        self.output_message = NO_USERS_FOUND_MESSAGE
        self.result_value = False
        self.json_results = {}
        self.invalid_entities: list[str] = []

    def _extract_action_parameters(self) -> None:
        self.params.user_email_addresses = extract_action_param(
            self.soar_action,
            param_name=USER_EMAIL_ADDRESSES_PARAM,
            print_value=True,
        )

    def _validate_params(self) -> None:
        """Validate action input parameters and target entities."""
        validator = ParameterValidator(self.soar_action)
        param_emails: set[str] = {
            validator.validate_email(USER_EMAIL_ADDRESSES_PARAM, email).lower()
            for email in validator.validate_csv(
                USER_EMAIL_ADDRESSES_PARAM,
                csv_string=self.params.user_email_addresses,
            )
        }

        entity_emails: set[str] = set()
        invalid_entities: list[str] = []
        seen_invalid: set[str] = set()
        for entity in self.soar_action.target_entities:
            if entity.entity_type.casefold() not in SUPPORTED_ENTITIES:
                continue
            valid_email = validator.validate_email(
                ENTITIES_PARAM,
                entity.identifier,
                default_value=None,
            )
            if valid_email:
                entity_emails.add(valid_email.lower())
            elif entity.identifier.casefold() not in seen_invalid:
                seen_invalid.add(entity.identifier.casefold())
                invalid_entities.append(entity.identifier)

        self.params.user_emails = entity_emails | param_emails
        self.invalid_entities = invalid_entities
        if not self.params.user_emails and self.invalid_entities:
            validator.validate_email(ENTITIES_PARAM, self.invalid_entities[0])
        if self.invalid_entities:
            self.logger.info(
                SKIPPED_ENTITIES_MESSAGE.format(", ".join(self.invalid_entities))
            )

    def _init_api_clients(self) -> GSuiteManager:
        return create_api_client(self.soar_action)

    def _perform_action(self, _: None) -> None:
        """Sign out validated users and compile action results."""
        not_found_users: list[str] = []
        validation_error_users: list[str] = []
        json_results: dict[str, SingleJson] = {}

        for primary_email in sorted(self.params.user_emails):
            try:
                self.api_client.sign_out_user(primary_email)
                json_results[primary_email] = {STATUS_KEY: STATUS_DONE}
            except GSuiteNotFoundException as e:
                not_found_users.append(primary_email)
                json_results[primary_email] = {
                    STATUS_KEY: STATUS_NOT_FOUND,
                    ERROR_MESSAGE_KEY: str(e),
                }
            except GSuiteValidationException as e:
                self.logger.error(
                    f"Validation error while signing out user {primary_email}: {e}."
                )
                self.logger.exception(e)
                validation_error_users.append(primary_email)
                json_results[primary_email] = {
                    STATUS_KEY: STATUS_FAILED,
                    ERROR_MESSAGE_KEY: str(e),
                }

        failed_users = sorted(not_found_users + validation_error_users)
        successful_users = sorted(self.params.user_emails.difference(failed_users))
        self.json_results = convert_dict_to_json_result_dict(json_results)
        self.result_value = bool(successful_users)
        self.output_message = self._build_output_message(
            successful_users=successful_users,
            failed_users=failed_users,
            validation_error_users=validation_error_users,
        )

    def _build_output_message(
        self,
        successful_users: list[str],
        failed_users: list[str],
        validation_error_users: list[str],
    ) -> str:
        """Build the summary output message for signed-out, failed, and skipped users."""
        skipped_message = (
            SKIPPED_ENTITIES_MESSAGE.format(", ".join(self.invalid_entities))
            if self.invalid_entities
            else ""
        )
        if not successful_users:
            base_message = (
                NOT_FOUND_MESSAGE.format(",".join(failed_users))
                if validation_error_users
                else NO_USERS_FOUND_MESSAGE
            )

            return (
                f"{base_message}\n{skipped_message}"
                if skipped_message
                else base_message
            )

        output_message = SUCCESS_MESSAGE.format(",".join(successful_users))
        if failed_users:
            output_message += NOT_FOUND_MESSAGE.format(",".join(failed_users))
        if skipped_message:
            if not output_message.endswith("\n"):
                output_message += "\n"
            output_message += skipped_message

        return output_message


def main() -> None:
    RevokeUserSessions().run()


if __name__ == "__main__":
    main()
