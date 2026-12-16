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

import requests
from soar_sdk.ScriptResult import (
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_FAILED,
    EXECUTION_STATE_TIMEDOUT,
)
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import EntityTypes
from soar_sdk.SiemplifyUtils import (
    convert_dict_to_json_result_dict,
    convert_unixtime_to_datetime,
    output_handler,
    unix_now,
)
from TIPCommon.extraction import extract_action_param, extract_configuration_param
from TIPCommon.transformation import construct_csv

from ..core.AzureADManager import AzureADManager, GroupMembershipQuery
from ..core.constants import (
    DEFAULT_API_ROOT,
    DEFAULT_LOGIN_API_ROOT,
    DEFAULT_REQUEST_TIMEOUT,
    FILTER_LOGIC_CONTAINS,
    FILTER_LOGIC_EQUALS,
    GROUP_FILTER_KEYS_MAPPING,
    INTEGRATION_DISPLAY_NAME,
    INTEGRATION_NAME,
    LIST_USERS_GROUPS_MEMBERSHIPS_SCRIPT_NAME,
    SELECT_ONE_FILTER_KEY,
)
from ..core.exceptions import (
    AzureADNotFoundError,
    AzureADPaginationError,
    AzureADTimeoutError,
)
from ..core.utils import convert_comma_separated_to_list

SUPPORTED_ENTITY_TYPES = [EntityTypes.USER]


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = LIST_USERS_GROUPS_MEMBERSHIPS_SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # configuration parameters
    client_id = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Client ID",
        is_mandatory=True,
    )
    client_secret = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Client Secret",
        is_mandatory=True,
    )
    tenant = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Directory ID",
        is_mandatory=True,
    )
    verify_ssl = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Verify SSL",
        default_value=False,
        input_type=bool,
    )
    api_root = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="API Root",
        default_value=DEFAULT_API_ROOT,
        print_value=True,
    )
    login_api_root = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Login API Root",
        default_value=DEFAULT_LOGIN_API_ROOT,
        print_value=True,
    )

    # action parameters
    username_string = extract_action_param(
        siemplify, param_name="User Name", print_value=True
    )
    only_security_enabled_groups = extract_action_param(
        siemplify,
        param_name="Return Only Security Enabled Groups",
        input_type=bool,
        print_value=True,
    )
    detailed_groups_information = extract_action_param(
        siemplify,
        param_name="Return Detailed Groups Information",
        input_type=bool,
        print_value=True,
    )

    filter_key = extract_action_param(
        siemplify, param_name="Filter Key", print_value=True
    )
    filter_logic = extract_action_param(
        siemplify, param_name="Filter Logic", print_value=True
    )
    filter_value = extract_action_param(
        siemplify, param_name="Filter Value", print_value=True
    )
    limit = extract_action_param(
        siemplify,
        param_name="Max Records To Return",
        default_value=50,
        input_type=int,
        print_value=True,
    )

    usernames = convert_comma_separated_to_list(username_string)

    siemplify.LOGGER.info("----------------- Main - Started -----------------")
    result_value = True
    status = EXECUTION_STATE_COMPLETED
    output_message = ""
    successful_entities = []
    not_found_entities: list[str] = []
    error_entities: list[str] = []
    timed_out_entities: list[str] = []
    no_groups_entities = []
    skipped_entities: list[str] = []
    json_results = {}
    suitable_entities = [
        entity
        for entity in siemplify.target_entities
        if entity.entity_type in SUPPORTED_ENTITY_TYPES
    ]

    try:
        if limit < 1:
            raise Exception(
                f'Invalid value was provided for "Max Records to Return": {limit}. Positive number '
                f"should be provided"
            )

        if filter_key == SELECT_ONE_FILTER_KEY and (
            filter_logic == FILTER_LOGIC_EQUALS or filter_logic == FILTER_LOGIC_CONTAINS
        ):
            raise Exception(
                f'you need to select a field from the "Filter Key" parameter'
            )

        manager = AzureADManager(
            client_id=client_id,
            client_secret=client_secret,
            tenant=tenant,
            verify_ssl=verify_ssl,
            api_root=api_root,
            login_api_root=login_api_root,
            force_check_connectivity=True,
            timeout=DEFAULT_REQUEST_TIMEOUT,
            logger=siemplify.LOGGER,
        )

        usernames = (
            usernames
            if usernames
            else [entity.identifier for entity in suitable_entities]
        )

        mapped_filter_key = GROUP_FILTER_KEYS_MAPPING.get(filter_key)
        membership_query = GroupMembershipQuery(
            only_security_enabled_groups=bool(only_security_enabled_groups),
            detailed_groups_information=bool(detailed_groups_information),
            filter_key=mapped_filter_key,
            filter_value=filter_value,
            filter_logic=filter_logic,
            limit=limit,
        )

        for idx, username in enumerate(usernames):
            if unix_now() >= siemplify.execution_deadline_unix_time_ms:
                siemplify.LOGGER.error(
                    f"Timed out. execution deadline "
                    f"({convert_unixtime_to_datetime(siemplify.execution_deadline_unix_time_ms)}) has passed"
                )
                status = EXECUTION_STATE_TIMEDOUT
                skipped_entities = usernames[idx:]
                break

            siemplify.LOGGER.info(f"\nStarted processing entity: {username}")

            try:
                user_groups = manager.get_user_groups_membership(
                    username=username,
                    query=membership_query,
                    execution_deadline_unix_time_ms=siemplify.execution_deadline_unix_time_ms,
                )

                if user_groups:
                    json_results[username] = [
                        user_group.as_json(detailed_groups_information)
                        for user_group in user_groups
                    ]
                    siemplify.result.add_data_table(
                        f"{username} Groups Memberships",
                        construct_csv(
                            [
                                user_group.to_table(detailed_groups_information)
                                for user_group in user_groups
                            ]
                        ),
                    )

                    successful_entities.append(username)
                else:
                    no_groups_entities.append(username)

            except AzureADNotFoundError as e:
                siemplify.LOGGER.error(
                    f"Entity {username} was not found in {INTEGRATION_DISPLAY_NAME}: {e}"
                )
                not_found_entities.append(username)
            except AzureADTimeoutError as e:
                siemplify.LOGGER.error(
                    f"Execution deadline timed out while processing entity {username}: {e}"
                )
                status = EXECUTION_STATE_TIMEDOUT
                timed_out_entities.append(username)
                skipped_entities = usernames[idx + 1 :]
                break
            except requests.Timeout as e:
                siemplify.LOGGER.error(
                    f"Request timed out while processing entity {username}: {e}"
                )
                timed_out_entities.append(username)
            except AzureADPaginationError as e:
                siemplify.LOGGER.error(
                    f"Pagination stopped early while processing entity {username}: {e}"
                )
                error_entities.append(f"{username}: {e}")
            except Exception as e:
                siemplify.LOGGER.error(
                    f"Failed processing entity: {username}: Error is: {e}"
                )
                error_entities.append(f"{username}: {e}")

            siemplify.LOGGER.info(f"Finished processing entity {username}\n")

        output_messages: list[str] = []

        if successful_entities:
            siemplify.result.add_result_json(
                convert_dict_to_json_result_dict(json_results)
            )
            output_messages.append(
                "Successfully found groups for the provided criteria for the following entities: \n{}".format(
                    "\n".join(successful_entities)
                )
            )

        if not_found_entities:
            output_messages.append(
                "The following entities were not found in the {}: \n{}".format(
                    INTEGRATION_DISPLAY_NAME, "\n".join(not_found_entities)
                )
            )

        if error_entities:
            error_entities_str = "\n".join(error_entities)
            output_messages.append(
                f"Failed to retrieve groups in {INTEGRATION_DISPLAY_NAME} "
                f"for the following entities: \n{error_entities_str}"
            )

        if no_groups_entities:
            output_messages.append(
                "No groups were found for the provided criteria for the following entities: \n{}".format(
                    "\n".join(no_groups_entities)
                )
            )

        if timed_out_entities:
            timed_out_entities_str = "\n".join(timed_out_entities)
            output_messages.append(
                f"Timed out while retrieving groups for the following entities: \n{timed_out_entities_str}"
            )

        if skipped_entities:
            skipped_entities_str = "\n".join(skipped_entities)
            output_messages.append(
                f"Action execution timed out. The following entities were skipped: \n{skipped_entities_str}"
            )

        if not successful_entities:
            result_value = False
            if status != EXECUTION_STATE_TIMEDOUT:
                if timed_out_entities:
                    status = EXECUTION_STATE_TIMEDOUT
                elif not error_entities:
                    output_messages = [
                        f"No groups were found in {INTEGRATION_DISPLAY_NAME}."
                    ]

        if filter_value is None and filter_key != SELECT_ONE_FILTER_KEY:
            output_messages.append(
                'The filter was not applied, because parameter "Filter Value" has an empty value.'
            )

        output_message = "\n".join(output_messages)

    except requests.Timeout as e:
        siemplify.LOGGER.error(
            f"Action {LIST_USERS_GROUPS_MEMBERSHIPS_SCRIPT_NAME} timed out: {e}"
        )
        status = EXECUTION_STATE_TIMEDOUT
        result_value = False
        output_message = (
            f"Action {LIST_USERS_GROUPS_MEMBERSHIPS_SCRIPT_NAME} timed out. Reason: {e}."
        )
    except Exception as e:
        siemplify.LOGGER.error(
            f"Error executing action {LIST_USERS_GROUPS_MEMBERSHIPS_SCRIPT_NAME}."
        )
        siemplify.LOGGER.exception(e)
        status = EXECUTION_STATE_FAILED
        result_value = False
        output_message = f"Error executing action {LIST_USERS_GROUPS_MEMBERSHIPS_SCRIPT_NAME}. Reason: {e}."

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(
        f"\n  status: {status}\n  is_success: {result_value}\n  output_message: {output_message}"
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
