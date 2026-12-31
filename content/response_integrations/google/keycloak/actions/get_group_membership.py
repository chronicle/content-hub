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

"""Keycloak - Get Group Membership action script."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import (
    construct_csv,
    convert_dict_to_json_result_dict,
    output_handler,
)
from TIPCommon.extraction import extract_action_param

from ..core.constants import ACTION_GET_GROUP_MEMBERSHIP, DEFAULT_MAX_RESULTS, INTEGRATION_NAME
from ..core.exceptions import (
    KeycloakAuthError,
    KeycloakManagerError,
    KeycloakValidationError,
)
from ..core.keycloak_manager import KeycloakManager, create_manager
from ..core.utils import (
    build_group_table_row,
    format_action_error,
    format_entity_action_message,
    get_target_users,
    parse_result_limit,
)

SCRIPT_NAME = f"{INTEGRATION_NAME} - {ACTION_GET_GROUP_MEMBERSHIP}"


@dataclass(frozen=True, slots=True)
class _GroupQuery:
    realm: str
    brief_representation: bool
    max_groups: int


def _fetch_user_groups(
    siemplify: SiemplifyAction,
    manager: KeycloakManager,
    identifier: str,
    query: _GroupQuery,
) -> list[dict[str, Any]]:
    """Resolve one user and fetch their Keycloak group memberships.

    Args:
        siemplify: Active ``SiemplifyAction`` context.
        manager: Configured ``KeycloakManager``.
        identifier: Target username or email address.
        query: Resolved realm, representation mode, and result limit.

    Returns:
        List of group representations for the user.

    """
    user = manager.resolve_user(identifier, realm=query.realm)
    groups = manager.get_user_groups(
        user["id"],
        realm=query.realm,
        brief_representation=query.brief_representation,
        max_results=query.max_groups,
    )
    rows = [build_group_table_row(group) for group in groups if isinstance(group, dict)]
    if rows:
        siemplify.result.add_entity_table(identifier, construct_csv(rows))
    return groups


def _execute(siemplify: SiemplifyAction) -> tuple[str, bool]:
    """Extract parameters and fetch group memberships for all targeted users.

    Args:
        siemplify: Active ``SiemplifyAction`` context.

    Returns:
        Tuple of ``(output_message, result_value)``.

    Raises:
        KeycloakAuthError: If Keycloak rejects authentication or authorization.
        KeycloakValidationError: If configuration or action parameters are invalid.

    """
    raw_user_identifiers = extract_action_param(
        siemplify,
        param_name="User Identifiers",
        default_value="",
        input_type=str,
        is_mandatory=False,
        print_value=True,
    )
    realm = extract_action_param(
        siemplify,
        param_name="Realm Name",
        default_value="",
        input_type=str,
        is_mandatory=False,
        print_value=True,
    )
    brief_representation = bool(
        extract_action_param(
            siemplify,
            param_name="Brief Representation",
            default_value=False,
            input_type=bool,
            is_mandatory=False,
            print_value=True,
        )
    )
    raw_max_groups = extract_action_param(
        siemplify,
        param_name="Max Groups To Return",
        default_value=str(DEFAULT_MAX_RESULTS),
        input_type=str,
        is_mandatory=True,
        print_value=True,
    )

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    max_groups = parse_result_limit(raw_max_groups, "Max Groups To Return")
    manager = create_manager(siemplify)
    target_realm = manager.resolve_realm(realm)
    group_query = _GroupQuery(
        realm=target_realm,
        brief_representation=brief_representation,
        max_groups=max_groups,
    )
    target_users = get_target_users(siemplify, raw_user_identifiers)

    successful: list[str] = []
    failed: list[str] = []
    json_results: dict[str, object] = {}

    for identifier, _ in target_users:
        try:
            json_results[identifier] = _fetch_user_groups(
                siemplify,
                manager,
                identifier,
                group_query,
            )
            successful.append(identifier)
        except (KeycloakAuthError, KeycloakValidationError):
            raise
        except KeycloakManagerError:
            siemplify.LOGGER.exception(f"Failed to retrieve groups for '{identifier}'.")
            failed.append(identifier)

    if json_results:
        siemplify.result.add_result_json(convert_dict_to_json_result_dict(json_results))

    output_message = format_entity_action_message(
        activity_present="retrieve group membership",
        activity_past="retrieved group membership",
        successful=successful,
        failed=failed,
    )
    return output_message, bool(json_results)


@output_handler
def main() -> None:
    """Execute the Get Group Membership action."""
    siemplify = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    status = EXECUTION_STATE_COMPLETED
    try:
        output_message, result_value = _execute(siemplify)
    except Exception as exc:
        output_message = format_action_error(ACTION_GET_GROUP_MEMBERSHIP, exc)
        siemplify.LOGGER.exception(output_message)
        status = EXECUTION_STATE_FAILED
        result_value = False

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}, Output: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
