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

"""Keycloak - Ping action script."""

from __future__ import annotations

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler

from ..core.constants import ACTION_PING, INTEGRATION_NAME
from ..core.keycloak_manager import create_manager

SCRIPT_NAME = f"{INTEGRATION_NAME} - {ACTION_PING}"


def _execute(siemplify: SiemplifyAction) -> tuple[str, bool]:
    """Run connectivity verification against the configured Keycloak realm.

    Args:
        siemplify: Active ``SiemplifyAction`` context.

    Returns:
        Tuple of ``(output_message, result_value)``.

    """
    manager = create_manager(siemplify)
    manager.test_connectivity()
    output_message = (
        f"Successfully connected to the {INTEGRATION_NAME} server realm "
        f"'{manager.default_realm}' at {manager.api_root}."
    )
    return output_message, True


@output_handler
def main() -> None:
    """Execute the Ping action."""
    siemplify = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    status = EXECUTION_STATE_COMPLETED
    try:
        output_message, result_value = _execute(siemplify)
    except Exception as exc:
        output_message = f"Failed to connect to the {INTEGRATION_NAME} server! Error is {exc}"
        siemplify.LOGGER.exception(output_message)
        status = EXECUTION_STATE_FAILED
        result_value = False

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}, Output: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
