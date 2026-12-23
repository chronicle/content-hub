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

"""Keycloak - Get Realms action script."""

from __future__ import annotations

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import construct_csv, output_handler
from TIPCommon.extraction import extract_action_param

from ..core.constants import ACTION_GET_REALMS, DEFAULT_MAX_RESULTS, INTEGRATION_NAME
from ..core.keycloak_manager import create_manager
from ..core.utils import build_realm_table_row, format_action_error, parse_result_limit

SCRIPT_NAME = f"{INTEGRATION_NAME} - {ACTION_GET_REALMS}"
TABLE_TITLE = "Keycloak Realms"


def _execute(siemplify: SiemplifyAction) -> tuple[str, bool]:
    """Fetch accessible Keycloak realms and attach JSON and table outputs.

    Args:
        siemplify: Active ``SiemplifyAction`` context.

    Returns:
        Tuple of ``(output_message, result_value)``.

    """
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
    raw_max_results = extract_action_param(
        siemplify,
        param_name="Max Realms To Return",
        default_value=str(DEFAULT_MAX_RESULTS),
        input_type=str,
        is_mandatory=True,
        print_value=True,
    )

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    max_results = parse_result_limit(raw_max_results, "Max Realms To Return")
    manager = create_manager(siemplify)
    realms = manager.get_realms(
        brief_representation=brief_representation,
        max_results=max_results,
    )
    siemplify.result.add_result_json(realms)

    if realms:
        rows = [build_realm_table_row(realm) for realm in realms if isinstance(realm, dict)]
        if rows:
            siemplify.result.add_data_table(TABLE_TITLE, construct_csv(rows))
        return f"Successfully returned {len(realms)} realm(s) from {INTEGRATION_NAME}.", True
    return f"No results were found for realms in {INTEGRATION_NAME}.", True


@output_handler
def main() -> None:
    """Execute the Get Realms action."""
    siemplify = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    status = EXECUTION_STATE_COMPLETED
    try:
        output_message, result_value = _execute(siemplify)
    except Exception as exc:
        output_message = format_action_error(ACTION_GET_REALMS, exc)
        siemplify.LOGGER.exception(output_message)
        status = EXECUTION_STATE_FAILED
        result_value = False

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}, Output: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
