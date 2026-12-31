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

import json
from typing import TYPE_CHECKING

from soar_sdk.SiemplifyDataModel import InsightType
from TIPCommon.base.action import Action, ExecutionState

# Import conntector related libraries
from ..core import insight_utils as insight
from ..core.conf import GET_SAMPLE_ATTACK_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import validate_integer_param
from ..core.vmray_api_manager import VMRay

if TYPE_CHECKING:
    from TIPCommon.types import Entity, SingleJson


def prepare_techniques_for_insight(response_dict: list[SingleJson]) -> str:
    """Build the HTML insight body listing each MITRE ATT&CK technique.

    Args:
        response_dict: Parsed techniques as returned by the VMRay manager.

    Returns:
        The HTML content.
    """
    message = "<br>"
    for technique in response_dict:
        technique_text = "<strong>%s - %s</strong>\n" % (
            insight.esc(technique.get("technique_id")),
            insight.esc(technique.get("technique")),
        )
        technique_text += "<strong>Tactics</strong>: %s\n" % insight.esc(",".join(technique.get("tactics") or []))
        technique_text += "<strong>VTI's</strong>: %s\n" % insight.esc(",".join((technique.get("vtis") or {}).keys()))
        message += technique_text + "<hr>"
    return message


class GetSampleMitreTechniques(Action):
    """Retrieve the MITRE ATT&CK techniques observed for a VMRay sample."""

    def __init__(self) -> None:
        super().__init__(GET_SAMPLE_ATTACK_SCRIPT_NAME)
        self.sample_id: str = ""
        self.create_insight: bool = False

    def _extract_action_parameters(self) -> None:
        """Read the integration and action parameters."""
        soar = self.soar_action
        api_key = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
        )
        url = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
        )
        ssl_verify = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME,
            param_name="Verify SSL",
            input_type=bool,
            is_mandatory=True,
            print_value=True,
        )
        self.sample_id = soar.extract_action_param(
            param_name="Sample ID", input_type=str, is_mandatory=True, print_value=True
        )
        self.create_insight = soar.extract_action_param(
            param_name="Create Insight", input_type=bool, is_mandatory=False, print_value=True
        )

        VMRayConfig.API_KEY = api_key
        VMRayConfig.URL = url
        VMRayConfig.SSL_VERIFY = ssl_verify

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Fetch the sample's MITRE techniques and report them as the action result."""
        try:
            self.sample_id = str(validate_integer_param(self.sample_id, "Sample ID"))
            self.api_client.authenticate()
            self.api_client.healthcheck()
            techniques = self.api_client.get_sample_mitre_techniques(self.sample_id)

            if techniques is None:
                self.output_message = f"No MITRE ATT&CK techniques were found for sample {self.sample_id}."
                self.result_value = False
                self.execution_state = ExecutionState.COMPLETED
                self.logger.info(f"{GET_SAMPLE_ATTACK_SCRIPT_NAME} found no data.")
                return

            self._report_techniques(self.api_client.parse_sample_mitre_attack_techniques(techniques))
        except Exception as err:
            self.execution_state = ExecutionState.FAILED
            self.output_message = (
                f"Failed to retrieve the MITRE ATT&CK techniques of sample {self.sample_id}. Error: {err}"
            )
            self.result_value = False
            self.logger.exception(err)

    def _report_techniques(self, parsed_techniques: list[SingleJson]) -> None:
        """Set a successful result, add the JSON result and optionally create the insight."""
        self.execution_state = ExecutionState.COMPLETED
        self.output_message = f"Sample Mitre ATT&CK techniques retrieved successfully for {self.sample_id}"
        self.result_value = True
        self.soar_action.result.add_result_json(json.dumps({"sample_techniques": parsed_techniques}))

        if self.create_insight:
            self._create_insight(parsed_techniques)

        self.logger.info(f"{GET_SAMPLE_ATTACK_SCRIPT_NAME} action finished successfully.")

    def _create_insight(self, parsed_techniques: list[SingleJson]) -> None:
        """Create the case insight; a failure here is logged but does not fail the action."""
        self.logger.info("Creating case insight for found MITRE ATT&CK Techniques.")
        try:
            self.soar_action.create_case_insight(
                triggered_by=INTEGRATION_NAME,
                title=f"MITRE ATT&CK Techniques for Sample {self.sample_id}",
                content=prepare_techniques_for_insight(parsed_techniques),
                entity_identifier="",
                severity=1,
                insight_type=InsightType.General,
            )
        except Exception as err:
            self.logger.exception(f"Insight creation failed. Error: {err}")


def main() -> None:
    """Run the Get Sample Mitre Techniques action."""
    GetSampleMitreTechniques().run()


if __name__ == "__main__":
    main()
