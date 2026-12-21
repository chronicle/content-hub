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
from ..core.conf import GET_CHILD_SAMPLES_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.vmray_api_manager import VMRay

VERDICT_ORDER = ["malicious", "suspicious", "unknown", "clean"]
MAX_INSIGHT_ROWS = 50


def _verdict_rank(verdict):
    try:
        return VERDICT_ORDER.index(verdict)
    except ValueError:
        return len(VERDICT_ORDER)


def prepare_child_samples_insight(child_samples, parent_sample_id):
    """
    Build the Case Wall insight for the files found inside a sample: verdict counts and a table
    (file name with its SHA256, type, sample link, relation, verdict), worst verdict first.
    A Depth column and the parent sample are added only when nested children were returned.
    :param child_samples: list as returned by VMRay.get_child_samples()
    :param parent_sample_id: id value of the sample the children belong to
    :return: str HTML content
    """
    items = sorted(
        enumerate(child_samples),
        key=lambda pair: (_verdict_rank(str(pair[1].get("verdict") or "unknown").lower()), pair[0]),
    )
    children = [child for _, child in items]

    counts = {}
    for child in children:
        verdict = str(child.get("verdict") or "unknown").lower()
        counts[verdict] = counts.get(verdict, 0) + 1

    depths = [child.get("depth") for child in children if child.get("depth") is not None]
    nested = any(depth > 1 for depth in depths)
    direct = sum(1 for depth in depths if depth == 1)
    subtitle = "%d child sample%s found" % (len(children), "" if len(children) == 1 else "s")
    if depths:
        subtitle += " (%d direct, %d nested)" % (direct, len(children) - direct) if nested else " (all direct children)"

    headers = ["File name", "Type", "Sample", "Relation"] + (["Depth"] if nested else []) + ["Verdict"]
    rows = []
    for child in children[:MAX_INSIGHT_ROWS]:
        extra = [("SHA256", child.get("sha256"))]
        if nested and child.get("parent_sample_id") is not None:
            extra.append(("Parent", child.get("parent_sample_id")))
        rows.append(
            [
                "<strong>%s</strong>%s" % (insight.esc(child.get("filename") or "-"), insight.sub_lines(extra)),
                insight.esc(child.get("type") or "-"),
                insight.link(child.get("web_url"), child.get("sample_id")),
                insight.esc(child.get("relation_type") or "-"),
            ]
            + ([insight.esc(child.get("depth") if child.get("depth") is not None else "-")] if nested else [])
            + [insight.verdict_text(child.get("verdict"))]
        )

    parts = [
        insight.title("VMRay Child Samples", subtitle),
        insight.tiles(
            [
                (verdict.capitalize(), count)
                for verdict, count in sorted(counts.items(), key=lambda kv: _verdict_rank(kv[0]))
            ],
            min_width=110,
        ),
        insight.data_table(headers, rows, nowrap_cols=(2, 3, len(headers) - 1)),
    ]
    if len(children) > MAX_INSIGHT_ROWS:
        parts.append(insight.note("+%d more child sample(s) in VMRay" % (len(children) - MAX_INSIGHT_ROWS)))
    return insight.card(*parts)


def worst_verdict(child_samples):
    """The most severe verdict among the children (drives the insight severity)."""
    verdicts = [str(child.get("verdict") or "unknown").lower() for child in child_samples]
    return min(verdicts, key=_verdict_rank) if verdicts else "unknown"


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = GET_CHILD_SAMPLES_SCRIPT_NAME

    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # Initializing integration parameters for Get Child Samples Action
    api_key = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
    )
    url = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
    )
    ssl_verify = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Verify SSL", input_type=bool, is_mandatory=True, print_value=True
    )

    # initializing action specific parameters for Get Child Samples Action
    sample_id = siemplify.extract_action_param(
        param_name="Sample ID", input_type=str, is_mandatory=True, print_value=True
    )

    create_insight = siemplify.extract_action_param(
        param_name="Create Insight", input_type=bool, default_value=True, is_mandatory=False, print_value=True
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

        # Retrieving child samples with given sample_id
        child_samples = vmray.get_child_samples(sample_id)

        # Checking child samples
        if child_samples is None:
            # the lookup itself failed (parent sample not found / API error), which is not the
            # same thing as a sample that simply has no children
            status = EXECUTION_STATE_FAILED
            output_message = "Failed to retrieve child samples for %s from VMRay." % sample_id
            result_value = False
            siemplify.LOGGER.info("%s action failed." % GET_CHILD_SAMPLES_SCRIPT_NAME)
        elif child_samples:
            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_COMPLETED

            # human readable message, showed in UI as the action result
            output_message = "Child samples retrieved successfully for %s" % sample_id

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = True

            # Adding sample metadata to result json
            siemplify.result.add_result_json(json.dumps({"child_samples": child_samples}))

            if create_insight:
                try:
                    siemplify.create_case_insight(
                        triggered_by=INTEGRATION_NAME,
                        title="VMRay Child Samples for Sample %s" % sample_id,
                        content=prepare_child_samples_insight(child_samples, sample_id),
                        entity_identifier="",
                        severity=insight.insight_severity(worst_verdict(child_samples)),
                        insight_type=InsightType.General,
                    )
                except Exception as err:
                    message = "Child samples insight creation failed. Error: %s" % err
                    siemplify.LOGGER.error(message)
                    output_message += " WARNING: %s" % message

            siemplify.LOGGER.info("%s action finished successfully." % GET_CHILD_SAMPLES_SCRIPT_NAME)
        else:
            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_FAILED

            # human readable message, showed in UI as the action result
            output_message = "No child sample for %s was found in VMRay database." % sample_id

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = False

            siemplify.LOGGER.info("%s action failed." % GET_CHILD_SAMPLES_SCRIPT_NAME)
    except Exception as err:
        # used to flag back to siemplify system, the action final status
        status = EXECUTION_STATE_FAILED

        # human readable message, showed in UI as the action result
        output_message = "Error occurred when retrieving child samples for %s. Error: %s" % (sample_id, err)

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
