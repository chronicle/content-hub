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

"""Keycloak - Get User Events action script."""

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

from ..core.constants import (
    ACTION_GET_USER_EVENTS,
    DEFAULT_MAX_RESULTS,
    INTEGRATION_NAME,
    TIME_FRAME_DEFAULT,
)
from ..core.exceptions import (
    KeycloakAuthError,
    KeycloakManagerError,
    KeycloakValidationError,
)
from ..core.keycloak_manager import KeycloakManager, UserEventsQuery, create_manager
from ..core.utils import (
    build_event_table_row,
    format_action_error,
    format_entity_action_message,
    get_target_users,
    parse_csv,
    parse_result_limit,
    resolve_time_range,
)

SCRIPT_NAME = f"{INTEGRATION_NAME} - {ACTION_GET_USER_EVENTS}"


@dataclass(frozen=True, slots=True)
class _ActionParams:
    raw_user_identifiers: str
    query: UserEventsQuery


def _extract_params(siemplify: SiemplifyAction) -> _ActionParams:
    """Extract and validate action parameters for Get User Events.

    Args:
        siemplify: Active ``SiemplifyAction`` context.

    Returns:
        Validated ``_ActionParams`` bundle.

    """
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
    raw_event_types = str(
        extract_action_param(
            siemplify,
            param_name="Event Types",
            default_value="",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        or ""
    )
    time_frame = str(
        extract_action_param(
            siemplify,
            param_name="Time Frame",
            default_value=TIME_FRAME_DEFAULT,
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        or TIME_FRAME_DEFAULT
    )
    raw_start_time = str(
        extract_action_param(
            siemplify,
            param_name="Start Time",
            default_value="",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        or ""
    )
    raw_end_time = str(
        extract_action_param(
            siemplify,
            param_name="End Time",
            default_value="",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        or ""
    )
    raw_max_events = extract_action_param(
        siemplify,
        param_name="Max Events To Return",
        default_value=str(DEFAULT_MAX_RESULTS),
        input_type=str,
        is_mandatory=True,
        print_value=True,
    )

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    event_types = parse_csv(raw_event_types)
    start_dt, end_dt = resolve_time_range(time_frame, raw_start_time, raw_end_time)
    max_events = parse_result_limit(raw_max_events, "Max Events To Return")
    return _ActionParams(
        raw_user_identifiers=raw_user_identifiers,
        query=UserEventsQuery(
            realm=realm or None,
            event_types=event_types or None,
            start_time=start_dt,
            end_time=end_dt,
            max_results=max_events,
        ),
    )


def _fetch_user_events(
    siemplify: SiemplifyAction,
    manager: KeycloakManager,
    identifier: str,
    query: UserEventsQuery,
) -> list[dict[str, Any]]:
    """Resolve one user and fetch stored Keycloak events matching ``query``.

    Args:
        siemplify: Active ``SiemplifyAction`` context.
        manager: Configured ``KeycloakManager``.
        identifier: Target username or email address.
        query: Event filter query.

    Returns:
        List of matching event representations.

    """
    user = manager.resolve_user(identifier, realm=query.realm)
    events = manager.get_user_events(user["id"], query=query)
    rows = [build_event_table_row(event) for event in events if isinstance(event, dict)]
    if rows:
        siemplify.result.add_entity_table(identifier, construct_csv(rows))
    return events


def _execute(siemplify: SiemplifyAction) -> tuple[str, bool]:
    """Run Get User Events across all targeted users.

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
    target_realm = manager.resolve_realm(params.query.realm)
    resolved_query = UserEventsQuery(
        realm=target_realm,
        event_types=params.query.event_types,
        start_time=params.query.start_time,
        end_time=params.query.end_time,
        max_results=params.query.max_results,
    )
    target_users = get_target_users(siemplify, params.raw_user_identifiers)

    successful: list[str] = []
    failed: list[str] = []
    json_results: dict[str, object] = {}

    for identifier, _ in target_users:
        try:
            json_results[identifier] = _fetch_user_events(siemplify, manager, identifier, resolved_query)
            successful.append(identifier)
        except (KeycloakAuthError, KeycloakValidationError):
            raise
        except KeycloakManagerError:
            siemplify.LOGGER.exception(f"Failed to retrieve events for '{identifier}'.")
            failed.append(identifier)

    if json_results:
        siemplify.result.add_result_json(convert_dict_to_json_result_dict(json_results))

    output_message = format_entity_action_message(
        activity_present="retrieve user events",
        activity_past="retrieved user events",
        successful=successful,
        failed=failed,
    )
    return output_message, bool(json_results)


@output_handler
def main() -> None:
    """Execute the Get User Events action."""
    siemplify = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    status = EXECUTION_STATE_COMPLETED
    try:
        output_message, result_value = _execute(siemplify)
    except Exception as exc:
        output_message = format_action_error(ACTION_GET_USER_EVENTS, exc)
        siemplify.LOGGER.exception(output_message)
        status = EXECUTION_STATE_FAILED
        result_value = False

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}, Output: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
