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

from __future__ import annotations

from soar_sdk.ScriptResult import EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler
from TIPCommon.extraction import extract_configuration_param

from ..core.constants import INTEGRATION_NAME
from ..core.SalesforceManager import SalesforceManager


@output_handler
def main() -> None:
    siemplify = SiemplifyAction()

    try:
        server_addr = extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name="Api Root",
            input_type=str,
            is_mandatory=True,
            print_value=True,
        )
        username = extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name="Username",
            input_type=str,
            is_mandatory=True,
            print_value=True,
        )
        password = extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name="Password",
            input_type=str,
            is_mandatory=True,
            print_value=False,
            remove_whitespaces=False,
        )
        token = extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name="Token",
            input_type=str,
            is_mandatory=True,
            print_value=False,
            remove_whitespaces=False,
        )
        verify_ssl = extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name="Verify SSL",
            default_value=False,
            input_type=bool,
            is_mandatory=True,
            print_value=True,
        )
        salesforce_manager = SalesforceManager(
            username, password, token, server_addr=server_addr, verify_ssl=verify_ssl
        )
        salesforce_manager.test_connectivity()
    except Exception as err:
        siemplify.LOGGER.exception(err)
        siemplify.end(
            f"Failed to connect to the Salesforce server! Error is {err}",
            "false",
            EXECUTION_STATE_FAILED,
        )
        return

    output_message = "Successfully connected."
    siemplify.end(output_message, "true")


if __name__ == "__main__":
    main()
