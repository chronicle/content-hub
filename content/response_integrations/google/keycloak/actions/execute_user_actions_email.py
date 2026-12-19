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

"""Keycloak - Execute User Actions Email action script."""

from __future__ import annotations

from dataclasses import dataclass

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import convert_dict_to_json_result_dict, output_handler
from TIPCommon.extraction import extract_action_param

from ..core.constants import ACTION_EXECUTE_USER_ACTIONS_EMAIL, INTEGRATION_NAME
from ..core.exceptions import (
    KeycloakAuthError,
    KeycloakManagerError,
    KeycloakValidationError,
)
from ..core.keycloak_manager import (
    ExecuteActionsEmailOptions,
    KeycloakManager,
    create_manager,
)
from ..core.utils import (
    format_action_error,
    format_entity_action_message,
    get_target_users,
    parse_csv,
    parse_positive_int,
)

SCRIPT_NAME = f"{INTEGRATION_NAME} - {ACTION_EXECUTE_USER_ACTIONS_EMAIL}"


@dataclass(frozen=True, slots=True)
class _ActionParams:
    actions: list[str]
    raw_user_identifiers: str
    options: ExecuteActionsEmailOptions


def _extract_params(siemplify: SiemplifyAction) -> _ActionParams:
    """Extract and validate action parameters for Execute User Actions Email.

    Args:
        siemplify: Active ``SiemplifyAction`` context.

    Returns:
        Validated ``_ActionParams`` bundle.

    Raises:
        KeycloakValidationError: If required actions or client/redirect parameters are invalid.

    """
    raw_actions = str(
        extract_action_param(
            siemplify,
            param_name="Required Actions",
            default_value="UPDATE_PASSWORD",
            input_type=str,
            is_mandatory=True,
            print_value=True,
        )
        or ""
    )
    raw_user_identifiers = str(
        extract_action_param(
            siemplify,
            param_name="User Identifiers",
            default_value="",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        or ""
    )
    raw_lifespan = extract_action_param(
        siemplify,
        param_name="Lifespan Seconds",
        default_value="",
        input_type=str,
        is_mandatory=False,
        print_value=True,
    )
    client_id = str(
        extract_action_param(
            siemplify,
            param_name="Client ID",
            default_value="",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        or ""
    )
    redirect_uri = str(
        extract_action_param(
            siemplify,
            param_name="Redirect URI",
            default_value="",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        or ""
    )
    realm = str(
        extract_action_param(
            siemplify,
            param_name="Realm Name",
            default_value="",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        or ""
    )

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    actions = parse_csv(raw_actions)
    if not actions:
        msg = "Parameter 'Required Actions' must contain at least one required action alias."
        raise KeycloakValidationError(msg)
    lifespan = parse_positive_int(raw_lifespan, "Lifespan Seconds")
    if redirect_uri.strip() and not client_id.strip():
        msg = "Parameter 'Client ID' is required when 'Redirect URI' is specified."
        raise KeycloakValidationError(msg)

    return _ActionParams(
        actions=actions,
        raw_user_identifiers=raw_user_identifiers,
        options=ExecuteActionsEmailOptions(
            realm=realm or None,
            lifespan=lifespan,
            client_id=client_id or None,
            redirect_uri=redirect_uri or None,
        ),
    )


def _send_email_for_user(
    manager: KeycloakManager,
    identifier: str,
    actions: list[str],
    options: ExecuteActionsEmailOptions,
) -> dict[str, object]:
    """Resolve one user and send the Keycloak execute-actions email.

    Args:
        manager: Configured ``KeycloakManager``.
        identifier: Target username or email address.
        actions: List of required action aliases.
        options: Resolved email options including target realm.

    Returns:
        Result summary dictionary for the user.

    """
    user = manager.resolve_user(identifier, realm=options.realm)
    user_id = user["id"]
    manager.execute_actions_email(user_id, actions=actions, options=options)
    return {
        "user_id": user_id,
        "realm": options.realm,
        "actions": actions,
        "email_sent": True,
    }


def _execute(siemplify: SiemplifyAction) -> tuple[str, bool]:
    """Run Execute User Actions Email across all targeted users.

    Args:
        siemplify: Active ``SiemplifyAction`` context.

    Returns:
        Tuple of ``(output_message, result_value)``.

    Raises:
        KeycloakAuthError: If Keycloak rejects authentication or authorization.
        KeycloakValidationError: If configuration or action parameters are invalid.

    """
    params = _extract_params(siemplify)
    manager = create_manager(siemplify)
    target_realm = manager.resolve_realm(params.options.realm)
    resolved_options = ExecuteActionsEmailOptions(
        realm=target_realm,
        lifespan=params.options.lifespan,
        client_id=params.options.client_id,
        redirect_uri=params.options.redirect_uri,
    )
    target_users = get_target_users(siemplify, params.raw_user_identifiers)

    successful: list[str] = []
    failed: list[str] = []
    json_results: dict[str, object] = {}

    for identifier, _ in target_users:
        try:
            json_results[identifier] = _send_email_for_user(manager, identifier, params.actions, resolved_options)
            successful.append(identifier)
        except (KeycloakAuthError, KeycloakValidationError):
            raise
        except KeycloakManagerError:
            siemplify.LOGGER.exception(f"Failed to send execute-actions email for '{identifier}'.")
            failed.append(identifier)

    if json_results:
        siemplify.result.add_result_json(convert_dict_to_json_result_dict(json_results))

    output_message = format_entity_action_message(
        activity_present="send execute-actions email",
        activity_past="sent execute-actions email",
        successful=successful,
        failed=failed,
    )
    return output_message, bool(successful) and not failed


@output_handler
def main() -> None:
    """Execute the Execute User Actions Email action."""
    siemplify = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    status = EXECUTION_STATE_COMPLETED
    try:
        output_message, result_value = _execute(siemplify)
    except Exception as exc:
        output_message = format_action_error(ACTION_EXECUTE_USER_ACTIONS_EMAIL, exc)
        siemplify.LOGGER.exception(output_message)
        status = EXECUTION_STATE_FAILED
        result_value = False

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}, Output: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
