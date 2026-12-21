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

import os
import tempfile

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

# Import Siemplify libraries
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import InsightType
from soar_sdk.SiemplifyUtils import output_handler

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import GET_SAMPLE_REPORT_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import binary_to_base64
from ..core.vmray_api_manager import VMRay


def prepare_report_for_insight(sample_id, sample_data):
    """
    Build the Case Wall insight for a sample report: verdict and VTI score, detections,
    SHA256 and a link to the full report in VMRay. The PDF itself is attached to the
    Case Wall separately, so this insight only points the analyst at the key facts.
    :param sample_id: id value of the sample
    :param sample_data: dict as returned by VMRay.parse_sample_data(), or None
        if the sample summary couldn't be retrieved
    :return: str HTML content
    """
    sample_data = sample_data or {}
    verdict = (sample_data.get("sample_verdict") or "not_available").lower()
    severity = sample_data.get("sample_severity")

    parts = [
        insight.title("VMRay Sample Report", "Sample %s" % sample_id),
        insight.hero(
            verdict,
            sample_data.get("sample_vti_score"),
            "VTI Score",
            badges=[("Severity: %s" % severity, insight.verdict_color(severity))] if severity else None,
        ),
    ]
    if sample_data:
        parts.append(insight.chips("Threat Names", sample_data.get("sample_threat_names"), "danger"))
        parts.append(insight.chips("Classifications", sample_data.get("sample_classifications"), "neutral"))
        parts.append(insight.hash_block([("SHA256", sample_data.get("sample_sha256hash"))]))
    parts.append(insight.more_info(sample_data.get("sample_webif_url"), "View Full Report in VMRay"))
    return insight.card(*parts)


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = GET_SAMPLE_REPORT_SCRIPT_NAME

    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # Initializing integration parameters for Get Sample Report Action
    api_key = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
    )
    url = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
    )
    ssl_verify = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Verify SSL", input_type=bool, is_mandatory=True, print_value=True
    )

    # initializing action specific parameters for Get Sample Report Action
    sample_id = siemplify.extract_action_param(
        param_name="Sample ID", input_type=str, is_mandatory=True, print_value=True
    )
    create_insight = siemplify.extract_action_param(
        param_name="Create Insight", input_type=bool, is_mandatory=False, print_value=True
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

        # Retrieving sample report with given sample_id
        sample_report = vmray.get_sample_report(sample_id)

        # Checking and parsing sample IOCs
        if sample_report is not None:
            # Keep the action-result attachment for inline viewing from the
            # action's own result tab (base64-encoded, as before).
            siemplify.result.add_attachment(
                title="Sample PDF Report",
                filename=f"sample_{sample_id}.pdf",
                file_contents=binary_to_base64(sample_report),
            )

            # Always attach the PDF to the Case Wall itself, regardless of
            # CREATE_INSIGHT - siemplify.result.add_attachment() above only
            # shows up in the action's own result tab, not on the Case Wall.
            attachment_error = None
            tmp_dir = tempfile.mkdtemp(prefix="vmray_sample_report_")
            tmp_file_path = os.path.join(tmp_dir, f"sample_{sample_id}.pdf")

            try:
                with open(tmp_file_path, "wb") as file_object:
                    file_object.write(sample_report)

                description = f"PDF report for sample {sample_id}"
                result = siemplify.add_attachment(tmp_file_path, description=description, is_favorite=True)
                siemplify.LOGGER.info("Result of add_attachment function %s" % result)
            except Exception as err:
                attachment_error = "Failed to attach PDF report to the case. Error: %s" % err
                siemplify.LOGGER.error(attachment_error)
            finally:
                try:
                    os.remove(tmp_file_path)
                except OSError:
                    pass

            if create_insight:
                siemplify.LOGGER.info("Creating case insight for PDF report.")

                try:
                    description = f"PDF report for sample {sample_id}"

                    try:
                        sample_data = vmray.parse_sample_data(vmray.get_sample(sample_id, sample_id=True))
                    except Exception as err:
                        siemplify.LOGGER.error("Couldn't retrieve sample summary for insight: %s" % err)
                        sample_data = None

                    message = prepare_report_for_insight(sample_id, sample_data)

                    siemplify.create_case_insight(
                        triggered_by=INTEGRATION_NAME,
                        title=f"VMRay PDF Report for Sample {sample_id}",
                        content=message,
                        entity_identifier="",
                        severity=1,
                        insight_type=InsightType.General,
                    )
                except Exception as err:
                    message = "Insight creation failed. Error: %s" % err
                    siemplify.LOGGER.error(message)
                    attachment_error = ((attachment_error + " | ") if attachment_error else "") + message

            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_COMPLETED

            # human readable message, showed in UI as the action result
            output_message = f"Sample report retrieved successfully for {sample_id}"
            if attachment_error:
                output_message += " WARNING: %s" % attachment_error

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = True

            siemplify.LOGGER.info("%s action finished successfully." % GET_SAMPLE_REPORT_SCRIPT_NAME)
        else:
            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_FAILED

            # human readable message, showed in UI as the action result
            output_message = f"Report for {sample_id} couldn't generated."

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = False

            siemplify.LOGGER.info("%s action failed." % GET_SAMPLE_REPORT_SCRIPT_NAME)
    except Exception as err:
        # used to flag back to siemplify system, the action final status
        status = EXECUTION_STATE_FAILED

        # human readable message, showed in UI as the action result
        output_message = f"Report for {sample_id} couldn't generated. Error: {err}"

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
