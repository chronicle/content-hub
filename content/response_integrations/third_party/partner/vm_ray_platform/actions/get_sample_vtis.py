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

import json

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

# Import Siemplify libraries
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import InsightType
from soar_sdk.SiemplifyUtils import output_handler

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import GET_SAMPLE_VTI_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.vmray_api_manager import VMRay


def prepare_vtis_for_insight(response_dict, sample_id, sample_webif_url=None):
    """
    Build the Case Wall insight for the sample's VMRay Threat Identifiers: a table sorted by
    score descending with score, category, operation and classification.
    :param response_dict: dict as returned by VMRay.parse_sample_vtis() ({category: [vti, ...]})
    :param sample_id: id value of the sample
    :param sample_webif_url: optional direct link to the sample in VMRay
    :return: str HTML content
    """
    rows = []
    index = 0
    for category, vtis in (response_dict or {}).items():
        for vti in vtis or []:
            rows.append({
                "category": category,
                "operation": vti.get("operation", ""),
                "score": vti.get("score", 0) or 0,
                "classifications": vti.get("classifications") or [],
                "_i": index,
            })
            index += 1

    if not rows:
        return insight.card(insight.empty_state("No VMRay threat identifiers available."))

    rows.sort(key=lambda row: (-row["score"], row["_i"]))

    table_rows = []
    for row in rows:
        try:
            score = max(0, min(5, int(row["score"])))
        except (TypeError, ValueError):
            score = 0
        table_rows.append([
            insight.badge("%d/5" % score, insight.score_color(score, 5), min_width=38),
            "<strong>%s</strong>" % insight.esc(row["category"]),
            insight.esc(row["operation"]),
            insight.inline_chips(row["classifications"]),
        ])

    return insight.card(
        insight.title(
            "VMRay Threat Identifiers", "%d %s" % (len(rows), "indicator" if len(rows) == 1 else "indicators")
        ),
        insight.data_table(["Score", "Category", "Operation", "Classification"], table_rows, nowrap_cols=(0, 1)),
        insight.more_info(sample_webif_url, "View Sample %s in VMRay" % sample_id),
    )


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = GET_SAMPLE_VTI_SCRIPT_NAME

    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # Initializing integration parameters for Get Sample VTI Action
    api_key = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
    )
    url = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
    )
    ssl_verify = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Verify SSL", input_type=bool, is_mandatory=True, print_value=True
    )

    # initializing action specific parameters for Get Sample VTI Action
    sample_id = siemplify.extract_action_param(
        param_name="Sample ID", input_type=str, is_mandatory=True, print_value=True
    )
    min_vti_score = siemplify.extract_action_param(
        param_name="Min VTI Score", input_type=str, is_mandatory=False, print_value=True
    )
    create_insight = siemplify.extract_action_param(
        param_name="Create Insight", input_type=bool, is_mandatory=False, print_value=True
    )

    VMRayConfig.API_KEY = api_key
    VMRayConfig.URL = url
    VMRayConfig.SSL_VERIFY = ssl_verify

    # check and initialize given parameters to config
    if min_vti_score is not None and min_vti_score.isnumeric():
        VMRayConfig.MIN_VTI_SCORE = int(min_vti_score)

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    # Initializing VMRay API Instance
    vmray = VMRay(siemplify.LOGGER, VMRayConfig)

    try:
        # Authenticating VMRay API
        vmray.authenticate()

        # Doing healtcheck for VMRay API endpoint
        vmray.healthcheck()

        # Retrieving sample VTIs with given sample_id
        sample_vtis = vmray.get_sample_vtis(sample_id)

        # Checking and parsing sample vtis
        if sample_vtis is not None:
            # Parsing sample VTI values
            parsed_vtis = vmray.parse_sample_vtis(sample_vtis)

            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_COMPLETED

            # human readable message, showed in UI as the action result
            output_message = f"Sample VTIs retrieved successfully for {sample_id}"

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = True

            # Adding sample metadata to result json
            siemplify.result.add_result_json(json.dumps({"sample_vtis": parsed_vtis}))

            if create_insight:
                siemplify.LOGGER.info("Creating case insight for found VTI's.")

                title = f"VMRay Threat Identifiers for Sample {sample_id}"

                # Best-effort: resolve the sample's webif link so the insight can
                # point back at the relevant sample/analyses in VMRay. Not having
                # it shouldn't fail the whole action.
                sample_webif_url = None
                try:
                    sample_data = vmray.parse_sample_data(vmray.get_sample(sample_id, sample_id=True))
                    sample_webif_url = sample_data.get("sample_webif_url")
                except Exception as err:
                    siemplify.LOGGER.error("Couldn't resolve sample webif URL for %s. Error: %s" % (sample_id, err))

                try:
                    message = prepare_vtis_for_insight(parsed_vtis, sample_id, sample_webif_url)

                    siemplify.create_case_insight(
                        triggered_by=INTEGRATION_NAME,
                        title=title,
                        content=message,
                        entity_identifier="",
                        severity=1,
                        insight_type=InsightType.General,
                    )
                except Exception as err:
                    message = "Insight creation failed. Error: %s" % err
                    siemplify.LOGGER.error(message)
                    output_message += " WARNING: %s" % message

            siemplify.LOGGER.info("%s action finished successfully." % GET_SAMPLE_VTI_SCRIPT_NAME)
        else:
            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_FAILED

            # human readable message, showed in UI as the action result
            output_message = f"No VTI for {sample_id} was found in VMRay database."

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = False

            siemplify.LOGGER.info("%s action failed." % GET_SAMPLE_VTI_SCRIPT_NAME)
    except Exception as err:
        # used to flag back to siemplify system, the action final status
        status = EXECUTION_STATE_FAILED

        # human readable message, showed in UI as the action result
        output_message = "No VTI for %s was found in VMRay database. Error: %s" % (sample_id, err)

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
