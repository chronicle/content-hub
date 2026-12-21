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
# Import built-in libraries
from __future__ import annotations

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

# Import Siemplify libraries
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler

# Import conntector related libraries
from ..core.conf import INTEGRATION_NAME, UNLOCK_REPORT_SCRIPT_NAME, VMRayConfig
from ..core.vmray_api_manager import VMRay


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = UNLOCK_REPORT_SCRIPT_NAME

    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # Initializing integration parameters for Unlock Report for the Sample Action
    api_key = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
    )
    url = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
    )
    ssl_verify = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Verify SSL", input_type=bool, is_mandatory=True, print_value=True
    )

    # initializing action specific parameters for Unlock Report for the Sample Action
    sample_id = siemplify.extract_action_param(
        param_name="Sample ID", input_type=str, is_mandatory=True, print_value=True
    )

    VMRayConfig.API_KEY = api_key
    VMRayConfig.URL = url
    VMRayConfig.SSL_VERIFY = ssl_verify

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    # Initializing VMRay API Instance
    vmray = VMRay(siemplify.LOGGER, VMRayConfig)

    try:
        # Authenticating VMRay API
        vmray.authenticate()

        # Doing healtcheck for VMRay API endpoint
        vmray.healthcheck()

        # Retrieving sample IOCs with given sample_id
        unlock_status = vmray.unlock_reports(sample_id)

        # Checking and parsing sample IOCs
        if unlock_status:
            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_COMPLETED

            # human readable message, showed in UI as the action result
            output_message = "Reports successfully unlocked for sample %s" % sample_id

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = True

            siemplify.LOGGER.info("%s action finished successfully." % UNLOCK_REPORT_SCRIPT_NAME)
        else:
            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_FAILED

            # human readable message, showed in UI as the action result
            output_message = "Couldn't unlock reports for sample %s." % sample_id

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = False

            siemplify.LOGGER.info("%s action failed." % UNLOCK_REPORT_SCRIPT_NAME)
    except Exception as err:
        # used to flag back to siemplify system, the action final status
        status = EXECUTION_STATE_FAILED

        # human readable message, showed in UI as the action result
        output_message = "Couldn't unlock reports for sample %s. Error: %s" % (sample_id, err)

        # Set a simple result value, used for playbook if\else and placeholders.
        result_value = False
        siemplify.LOGGER.exception(err)

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")

    siemplify.LOGGER.info(
        "\n  status: %s\n  result_value: %s\n  output_message: %s" % (status, result_value, output_message)
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
