# Copyright 2026 VMRay GmbH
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

from TIPCommon.base.action import Action, ExecutionState

# Import conntector related libraries
from ..core.conf import INTEGRATION_NAME, PING_SCRIPT_NAME, VMRayConfig
from ..core.vmray_api_manager import VMRay

if TYPE_CHECKING:
    from TIPCommon.types import Entity


class Ping(Action):
    """Check that the configured VMRay server is reachable and accepts the API key."""

    def __init__(self) -> None:
        super().__init__(PING_SCRIPT_NAME)

    def _extract_action_parameters(self) -> None:
        """Read the integration parameters into the shared VMRay configuration."""
        soar = self.soar_action
        VMRayConfig.API_KEY = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
        )
        VMRayConfig.URL = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
        )
        VMRayConfig.SSL_VERIFY = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME,
            param_name="Verify SSL",
            input_type=bool,
            is_mandatory=True,
            print_value=True,
        )

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Authenticate and run the health check, reporting the outcome as the action result."""
        try:
            self.api_client.authenticate()
            self.api_client.healthcheck()
        except Exception as err:
            self.logger.exception(err)
            self.output_message = f"Failed to connect to the VMRay server! Error is {err}"
            self.result_value = False
            self.execution_state = ExecutionState.FAILED
            return

        self.output_message = "Successfully connected to the VMRay server with the provided connection parameters!"
        self.result_value = True
        self.execution_state = ExecutionState.COMPLETED
        self.logger.info(f"{PING_SCRIPT_NAME} action finished successfully.")


def main() -> None:
    """Run the Ping action."""
    Ping().run()


if __name__ == "__main__":
    main()
