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

"""Keycloak - List User Sessions action script."""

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

from ..core.constants import ACTION_LIST_USER_SESSIONS, DEFAULT_MAX_RESULTS, INTEGRATION_NAME
from ..core.exceptions import (
    KeycloakAuthError,
    KeycloakManagerError,
    KeycloakValidationError,
)
from ..core.keycloak_manager import KeycloakManager, create_manager
from ..core.utils import (
    build_session_table_row,
    format_action_error,
    format_entity_action_message,
    get_target_users,
    normalize_session,
    parse_result_limit,
)

SCRIPT_NAME = f"{INTEGRATION_NAME} - {ACTION_LIST_USER_SESSIONS}"


def _fetch_user_sessions(
    siemplify: SiemplifyAction,
    manager: KeycloakManager,
    identifier: str,
    target_realm: str,
    *,
    max_sessions: int,
) -> list[dict[str, Any]]:
    """Resolve one user and fetch normalized active sessions.

    Args:
        siemplify: Active ``SiemplifyAction`` context.
        manager: Configured ``KeycloakManager``.
        identifier: Target username or email address.
        target_realm: Resolved Keycloak realm name.
        max_sessions: Maximum number of sessions to return.

    Returns:
        List of normalized session dictionaries.

    """
    user = manager.resolve_user(identifier, realm=target_realm)
    raw_sessions = manager.get_user_sessions(user["id"], realm=target_realm, max_results=max_sessions)
    sessions = [normalize_session(session) if isinstance(session, dict) else session for session in raw_sessions]
    rows = [build_session_table_row(session) for session in sessions if isinstance(session, dict)]
    if rows:
        siemplify.result.add_entity_table(identifier, construct_csv(rows))
    return sessions


def _execute(siemplify: SiemplifyAction) -> tuple[str, bool]:
    """Extract parameters and fetch active sessions for all targeted users.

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
    raw_max_sessions = extract_action_param(
        siemplify,
        param_name="Max Sessions To Return",
        default_value=str(DEFAULT_MAX_RESULTS),
        input_type=str,
        is_mandatory=True,
        print_value=True,
    )

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    max_sessions = parse_result_limit(raw_max_sessions, "Max Sessions To Return")
    manager = create_manager(siemplify)
    target_realm = manager.resolve_realm(realm)
    target_users = get_target_users(siemplify, raw_user_identifiers)

    successful: list[str] = []
    failed: list[str] = []
    json_results: dict[str, object] = {}

    for identifier, _ in target_users:
        try:
            json_results[identifier] = _fetch_user_sessions(
                siemplify,
                manager,
                identifier,
                target_realm,
                max_sessions=max_sessions,
            )
            successful.append(identifier)
        except (KeycloakAuthError, KeycloakValidationError):
            raise
        except KeycloakManagerError:
            siemplify.LOGGER.exception(f"Failed to list sessions for '{identifier}'.")
            failed.append(identifier)

    if json_results:
        siemplify.result.add_result_json(convert_dict_to_json_result_dict(json_results))

    output_message = format_entity_action_message(
        activity_present="list active sessions",
        activity_past="listed active sessions",
        successful=successful,
        failed=failed,
    )
    return output_message, bool(json_results)


@output_handler
def main() -> None:
    """Execute the List User Sessions action."""
    siemplify = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    status = EXECUTION_STATE_COMPLETED
    try:
        output_message, result_value = _execute(siemplify)
    except Exception as exc:
        output_message = format_action_error(ACTION_LIST_USER_SESSIONS, exc)
        siemplify.LOGGER.exception(output_message)
        status = EXECUTION_STATE_FAILED
        result_value = False

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}, Output: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
