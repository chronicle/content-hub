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
"""VMRay - Delete Tag of submission

Removes one or more comma-separated tags from a VMRay submission and
reports, per tag, whether it succeeded or failed.
"""

from __future__ import annotations

# Import built-in libraries
import json

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

# Import Siemplify libraries
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import construct_csv, output_handler

# Import conntector related libraries
from ..core.conf import COMMON_ACTION_ERROR_MESSAGE, DELETE_TAG_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import csv_to_list, validate_integer_param, validate_tag
from ..core.vmray_api_manager import VMRay
from ..core.vmray_exceptions import (
    InvalidIntegerException,
    InvalidTagException,
    SubmissionNotFoundException,
    TagNotFoundException,
)


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = DELETE_TAG_SCRIPT_NAME

    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # Initializing integration parameters
    api_key = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
    )
    url = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
    )
    ssl_verify = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Verify SSL", input_type=bool, is_mandatory=True, print_value=True
    )

    # Action specific parameters
    submission_id_raw = siemplify.extract_action_param(
        param_name="Submission ID", input_type=str, is_mandatory=True, print_value=True
    )
    tag_name_raw = siemplify.extract_action_param(
        param_name="Tag Name", input_type=str, is_mandatory=True, print_value=True
    )

    VMRayConfig.API_KEY = api_key
    VMRayConfig.URL = url
    VMRayConfig.SSL_VERIFY = ssl_verify

    status = EXECUTION_STATE_FAILED
    result_value = False
    output_message = ""
    json_results = []
    table_rows = []
    successful_tags = []
    failed_tags = []

    try:
        # Validate/trim the Submission ID and the comma-separated tag list
        submission_id = validate_integer_param(submission_id_raw, "Submission ID")
        tags = csv_to_list(tag_name_raw)

        if not tags:
            raise InvalidTagException("Please provide at least one value in 'Tag Name'.")

        siemplify.LOGGER.info("----------------- Main - Started -----------------")

        # Initializing VMRay API Instance
        vmray = VMRay(siemplify.LOGGER, VMRayConfig)
        vmray.authenticate()
        vmray.healthcheck()

        output_lines = []

        for tag in tags:
            try:
                validate_tag(tag)
                response = vmray.delete_submission_tag(submission_id, tag)

                successful_tags.append(tag)
                json_results.append({
                    "Tag": tag,
                    "SubmissionId": submission_id,
                    "Status": "success",
                    "Result": response,
                })
                table_rows.append({"Tag": tag, "Status": "success"})
                output_lines.append("Successfully removed tag: %s from submission %s." % (tag, submission_id))

                siemplify.LOGGER.info("Tag '%s' removed from submission %s." % (tag, submission_id))

            except SubmissionNotFoundException as tag_err:
                failed_tags.append(tag)
                json_results.append({
                    "Tag": tag,
                    "SubmissionId": submission_id,
                    "Status": "failed",
                    "Error": str(tag_err),
                })
                table_rows.append({"Tag": tag, "Status": "failed"})
                output_lines.append(str(tag_err))
                siemplify.LOGGER.error("Submission %s was not found while removing tag '%s'." % (submission_id, tag))

            except TagNotFoundException as tag_err:
                failed_tags.append(tag)
                json_results.append({
                    "Tag": tag,
                    "SubmissionId": submission_id,
                    "Status": "failed",
                    "Error": str(tag_err),
                })
                table_rows.append({"Tag": tag, "Status": "failed"})
                output_lines.append(str(tag_err))
                siemplify.LOGGER.error("Tag '%s' was not found on submission %s." % (tag, submission_id))

            except Exception as tag_err:
                failed_tags.append(tag)
                json_results.append({
                    "Tag": tag,
                    "SubmissionId": submission_id,
                    "Status": "failed",
                    "Error": str(tag_err),
                })
                table_rows.append({"Tag": tag, "Status": "failed"})
                output_lines.append(
                    'Failed to remove tag: %s from submission %s. Error is "%s"' % (tag, submission_id, tag_err)
                )
                siemplify.LOGGER.error(
                    "Failed to remove tag '%s' from submission %s. Error: %s" % (tag, submission_id, tag_err)
                )

        if table_rows:
            siemplify.result.add_data_table("Delete Tag Results", construct_csv(table_rows))

        siemplify.result.add_result_json(json.dumps(json_results))

        output_message = "\n".join(output_lines)

        if successful_tags:
            status = EXECUTION_STATE_COMPLETED
            result_value = True
        else:
            status = EXECUTION_STATE_FAILED
            result_value = False

        siemplify.LOGGER.info(
            "%s action finished. Succeeded: %s, Failed: %s"
            % (DELETE_TAG_SCRIPT_NAME, len(successful_tags), len(failed_tags))
        )

    except (InvalidIntegerException, InvalidTagException) as err:
        status = EXECUTION_STATE_FAILED
        result_value = False
        output_message = str(err)
        siemplify.LOGGER.error("%s action failed. Reason: %s" % (DELETE_TAG_SCRIPT_NAME, err))

    except Exception as err:
        status = EXECUTION_STATE_FAILED
        result_value = False
        output_message = COMMON_ACTION_ERROR_MESSAGE % (DELETE_TAG_SCRIPT_NAME, err)
        siemplify.LOGGER.exception(err)

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(
        "\n  status: %s\n  result_value: %s\n  output_message: %s" % (status, result_value, output_message)
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
