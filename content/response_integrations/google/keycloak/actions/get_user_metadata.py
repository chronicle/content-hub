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

"""Keycloak - Get User Metadata action script."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import (
    construct_csv,
    convert_dict_to_json_result_dict,
    output_handler,
)
from TIPCommon.extraction import extract_action_param

from ..core.constants import ACTION_GET_USER_METADATA, INTEGRATION_NAME
from ..core.exceptions import (
    KeycloakAuthError,
    KeycloakManagerError,
    KeycloakValidationError,
)
from ..core.keycloak_manager import KeycloakManager, create_manager
from ..core.utils import (
    build_user_enrichment,
    build_user_table_row,
    format_action_error,
    format_enrichment_message,
    format_entity_action_message,
    get_target_users,
)

if TYPE_CHECKING:
    from soar_sdk.SiemplifyDataModel import DomainEntityInfo

SCRIPT_NAME = f"{INTEGRATION_NAME} - {ACTION_GET_USER_METADATA}"


def _fetch_and_enrich_user(
    siemplify: SiemplifyAction,
    manager: KeycloakManager,
    target: tuple[str, DomainEntityInfo | None],
    target_realm: str,
    *,
    enrich_entities: bool,
) -> tuple[dict[str, Any], DomainEntityInfo | None]:
    """Fetch metadata for one user, attach its entity table, and optionally enrich it.

    Args:
        siemplify: Active ``SiemplifyAction`` context.
        manager: Configured ``KeycloakManager``.
        target: Pair of ``(identifier, scoped_entity_or_none)``.
        target_realm: Resolved Keycloak realm name.
        enrich_entities: Whether to write ``Keycloak_*`` enrichment fields onto the entity.

    Returns:
        Tuple of ``(user_representation, updated_entity_or_none)``.

    """
    identifier, entity = target
    matched = manager.resolve_user(identifier, realm=target_realm)
    user = manager.get_user(matched["id"], realm=target_realm)
    siemplify.result.add_entity_table(
        identifier,
        construct_csv([build_user_table_row(user, target_realm)]),
    )
    updated_entity: DomainEntityInfo | None = None
    if enrich_entities and entity is not None:
        enrichment = build_user_enrichment(user, target_realm)
        if enrichment:
            entity.additional_properties.update(enrichment)
            entity.is_enriched = True
            updated_entity = entity
    return user, updated_entity


def _execute(siemplify: SiemplifyAction) -> tuple[str, bool]:
    """Extract parameters and fetch metadata for all targeted users.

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
    enrich_entities = bool(
        extract_action_param(
            siemplify,
            param_name="Enrich Entities",
            default_value=True,
            input_type=bool,
            is_mandatory=False,
            print_value=True,
        )
    )

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    manager = create_manager(siemplify)
    target_realm = manager.resolve_realm(realm)
    target_users = get_target_users(siemplify, raw_user_identifiers)

    successful: list[str] = []
    failed: list[str] = []
    json_results: dict[str, object] = {}
    entities_to_update: list[DomainEntityInfo] = []

    for identifier, entity in target_users:
        try:
            user, updated_entity = _fetch_and_enrich_user(
                siemplify,
                manager,
                (identifier, entity),
                target_realm,
                enrich_entities=enrich_entities,
            )
            json_results[identifier] = user
            if updated_entity is not None:
                entities_to_update.append(updated_entity)
            successful.append(identifier)
        except (KeycloakAuthError, KeycloakValidationError):
            raise
        except KeycloakManagerError:
            siemplify.LOGGER.exception(f"Failed to retrieve metadata for '{identifier}'.")
            failed.append(identifier)

    if entities_to_update:
        siemplify.update_entities(entities_to_update)
    if json_results:
        siemplify.result.add_result_json(convert_dict_to_json_result_dict(json_results))

    if enrich_entities:
        output_message = format_enrichment_message(successful, failed)
    else:
        output_message = format_entity_action_message(
            activity_present="retrieve user metadata",
            activity_past="retrieved user metadata",
            successful=successful,
            failed=failed,
        )
    return output_message, bool(json_results)


@output_handler
def main() -> None:
    """Execute the Get User Metadata action."""
    siemplify = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    status = EXECUTION_STATE_COMPLETED
    try:
        output_message, result_value = _execute(siemplify)
    except Exception as exc:
        output_message = format_action_error(ACTION_GET_USER_METADATA, exc)
        siemplify.LOGGER.exception(output_message)
        status = EXECUTION_STATE_FAILED
        result_value = False

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}, Output: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
