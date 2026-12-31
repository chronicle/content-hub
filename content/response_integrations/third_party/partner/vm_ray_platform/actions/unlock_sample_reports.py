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

from ..core.conf import INTEGRATION_NAME, UNLOCK_REPORT_SCRIPT_NAME, VMRayConfig

# Import conntector related libraries
from ..core.utils_manager import validate_integer_param
from ..core.vmray_api_manager import VMRay

if TYPE_CHECKING:
    from TIPCommon.types import Entity


class UnlockSampleReports(Action):
    """Unlock the reports of a VMRay sample."""

    def __init__(self) -> None:
        super().__init__(UNLOCK_REPORT_SCRIPT_NAME)
        self.sample_id: str = ""

    def _extract_action_parameters(self) -> None:
        """Read the integration and action parameters."""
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
        self.sample_id = soar.extract_action_param(
            param_name="Sample ID", input_type=str, is_mandatory=True, print_value=True
        )

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Authenticate, unlock the sample's reports and report the outcome."""
        try:
            self.sample_id = str(validate_integer_param(self.sample_id, "Sample ID"))
            self.api_client.authenticate()
            self.api_client.healthcheck()
            unlock_status = self.api_client.unlock_reports(self.sample_id)
        except Exception as err:
            self.logger.exception(err)
            self.output_message = f"Couldn't unlock reports for sample {self.sample_id}. Error: {err}"
            self.result_value = False
            self.execution_state = ExecutionState.FAILED
            return

        if unlock_status:
            self.output_message = f"Reports successfully unlocked for sample {self.sample_id}"
            self.result_value = True
            self.execution_state = ExecutionState.COMPLETED
            self.logger.info(f"{UNLOCK_REPORT_SCRIPT_NAME} action finished successfully.")
        else:
            self.output_message = f"Couldn't unlock reports for sample {self.sample_id}."
            self.result_value = False
            self.execution_state = ExecutionState.FAILED
            self.logger.info(f"{UNLOCK_REPORT_SCRIPT_NAME} action failed.")


def main() -> None:
    """Run the Unlock Sample Reports action."""
    UnlockSampleReports().run()


if __name__ == "__main__":
    main()
