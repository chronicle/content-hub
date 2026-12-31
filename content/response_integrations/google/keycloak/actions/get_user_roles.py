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

"""Keycloak - Get User Roles action script."""

from __future__ import annotations

from typing import Any

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import (
    construct_csv,
    convert_dict_to_json_result_dict,
    output_handler,
)
from TIPCommon.extraction import extract_action_param

from ..core.constants import ACTION_GET_USER_ROLES, INTEGRATION_NAME
from ..core.exceptions import (
    KeycloakAuthError,
    KeycloakManagerError,
    KeycloakValidationError,
)
from ..core.keycloak_manager import KeycloakManager, create_manager
from ..core.utils import (
    build_role_table_rows,
    format_action_error,
    format_entity_action_message,
    get_target_users,
    normalize_role_mappings,
)

SCRIPT_NAME = f"{INTEGRATION_NAME} - {ACTION_GET_USER_ROLES}"


def _fetch_user_roles(
    siemplify: SiemplifyAction,
    manager: KeycloakManager,
    identifier: str,
    target_realm: str,
) -> dict[str, Any]:
    """Resolve one user and fetch normalized realm and client role mappings.

    Args:
        siemplify: Active ``SiemplifyAction`` context.
        manager: Configured ``KeycloakManager``.
        identifier: Target username or email address.
        target_realm: Resolved Keycloak realm name.

    Returns:
        Normalized role mappings dictionary.

    """
    user = manager.resolve_user(identifier, realm=target_realm)
    raw_mappings = manager.get_user_role_mappings(user["id"], realm=target_realm)
    normalized = normalize_role_mappings(raw_mappings)
    rows = build_role_table_rows(normalized)
    if rows:
        siemplify.result.add_entity_table(identifier, construct_csv(rows))
    return normalized


def _execute(siemplify: SiemplifyAction) -> tuple[str, bool]:
    """Extract parameters and fetch role mappings for all targeted users.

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

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    manager = create_manager(siemplify)
    target_realm = manager.resolve_realm(realm)
    target_users = get_target_users(siemplify, raw_user_identifiers)

    successful: list[str] = []
    failed: list[str] = []
    json_results: dict[str, object] = {}

    for identifier, _ in target_users:
        try:
            json_results[identifier] = _fetch_user_roles(siemplify, manager, identifier, target_realm)
            successful.append(identifier)
        except (KeycloakAuthError, KeycloakValidationError):
            raise
        except KeycloakManagerError:
            siemplify.LOGGER.exception(f"Failed to retrieve roles for '{identifier}'.")
            failed.append(identifier)

    if json_results:
        siemplify.result.add_result_json(convert_dict_to_json_result_dict(json_results))

    output_message = format_entity_action_message(
        activity_present="retrieve user roles",
        activity_past="retrieved user roles",
        successful=successful,
        failed=failed,
    )
    return output_message, bool(json_results)


@output_handler
def main() -> None:
    """Execute the Get User Roles action."""
    siemplify = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    status = EXECUTION_STATE_COMPLETED
    try:
        output_message, result_value = _execute(siemplify)
    except Exception as exc:
        output_message = format_action_error(ACTION_GET_USER_ROLES, exc)
        siemplify.LOGGER.exception(output_message)
        status = EXECUTION_STATE_FAILED
        result_value = False

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}, Output: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
