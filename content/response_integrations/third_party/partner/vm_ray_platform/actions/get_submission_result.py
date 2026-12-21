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
from ..core.conf import GET_SUBMISSION_RESULT_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.vmray_api_manager import VMRay

MAX_CHILD_SAMPLES_SHOWN = 10


def prepare_summary_for_insight(submission, hierarchy):
    """
    Build the Case Wall summary card for the submission: verdict and score, key facts,
    detections, hashes, the analyses that ran and the child samples, plus a link to the
    full result in VMRay. Meant to be the one card an analyst looks at first, before the
    detailed IOC/VTI/screenshot/report output of the other VMRay actions.
    :param submission: parsed submission dict
    :param hierarchy: dict as returned by VMRay.get_submission_hierarchy(), or None
    :return: str HTML content for the insight
    """
    submission = submission or {}
    sample = (hierarchy or {}).get("sample") or {}
    analyses = submission.get("analyses") or []
    children = (hierarchy or {}).get("children") or []

    verdict = (submission.get("submission_verdict") or sample.get("sample_verdict") or "not_available").lower()
    severity = submission.get("submission_severity") or sample.get("sample_severity")
    webif_url = submission.get("submission_webif_url") or sample.get("sample_webif_url")
    subject = submission.get("submission_original_filename") or submission.get("submission_original_url")
    vti_score = sample.get("sample_vti_score")

    parts = [
        insight.title("VMRay Submission Summary", subject),
        insight.hero(
            verdict,
            submission.get("submission_score"),
            "Score",
            badges=[("Severity: %s" % severity, insight.verdict_color(severity))] if severity else None,
        ),
        insight.tiles([
            ("Submission ID", submission.get("submission_id")),
            ("Sample ID", submission.get("submission_sample_id") or sample.get("sample_id")),
            ("VTI Score", "%s / 100" % vti_score if vti_score is not None else None),
            ("Submitted", submission.get("submission_created")),
            ("Finished", "Yes" if submission.get("submission_finished") else None),
            ("Analyses", insight.count_summary(analyses, lambda a: a.get("status"))),
            ("Analysis Verdicts", insight.count_summary(analyses, lambda a: a.get("verdict"))),
            ("Child Samples", insight.count_summary(children, lambda c: (c.get("sample") or {}).get("sample_verdict"))),
        ]),
    ]

    # Detections come from the parent sample, so they are only shown when the hierarchy was requested.
    if sample:
        parts.append(insight.chips("Threat Names", sample.get("sample_threat_names"), "danger"))
        parts.append(insight.chips("Classifications", sample.get("sample_classifications"), "neutral"))

    parts.append(
        insight.hash_block([
            ("SHA256", submission.get("submission_sample_sha256") or sample.get("sample_sha256hash")),
            ("SHA1", sample.get("sample_sha1hash")),
            ("MD5", sample.get("sample_md5hash")),
        ])
    )

    if analyses:
        has_status = any(a.get("status") for a in analyses)
        headers = ["Analysis ID"] + (["Status"] if has_status else []) + ["Verdict"]
        rows = [
            [insight.esc(a.get("analysis_id"))]
            + ([insight.esc(a.get("status") or "-")] if has_status else [])
            + [insight.verdict_text(a.get("verdict"))]
            for a in analyses
        ]
        parts.append(insight.section_title("Analyses", "%d" % len(analyses)))
        parts.append(insight.data_table(headers, rows, nowrap_cols=(0,)))

    if children:
        shown = children[:MAX_CHILD_SAMPLES_SHOWN]
        rows = []
        for node in shown:
            child = node.get("sample") or {}
            sha256 = child.get("sample_sha256hash")
            detections = insight.join_values(
                (child.get("sample_threat_names") or []) + (child.get("sample_classifications") or [])
            )
            rows.append([
                insight.verdict_text(child.get("sample_verdict")),
                insight.link(child.get("sample_webif_url"), child.get("sample_id")),
                insight.esc("%s / 100" % child["sample_vti_score"])
                if child.get("sample_vti_score") is not None
                else "-",
                insight.code(sha256[:16] + "...") if sha256 else "-",
                insight.esc(detections) if detections else "-",
            ])
        parts.append(insight.section_title("Child Samples", "%d" % len(children)))
        parts.append(
            insight.data_table(["Verdict", "Sample", "VTI", "SHA256", "Detections"], rows, nowrap_cols=(0, 1, 2))
        )
        if len(children) > len(shown):
            parts.append(insight.note("+%d more child sample(s) in VMRay" % (len(children) - len(shown))))

    parts.append(insight.more_info(webif_url, "View Full Result in VMRay"))
    return insight.card(*parts)


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = GET_SUBMISSION_RESULT_SCRIPT_NAME

    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # Initializing integration parameters for Get Submission Result Action
    api_key = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
    )
    url = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
    )
    ssl_verify = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Verify SSL", input_type=bool, is_mandatory=True, print_value=True
    )

    # initializing action specific parameters for Get Submission Result Action
    submission_id = siemplify.extract_action_param(
        param_name="Submission ID", input_type=str, is_mandatory=True, print_value=True
    )
    include_hierarchy = siemplify.extract_action_param(
        param_name="Include Hierarchy", input_type=bool, default_value=True, is_mandatory=False, print_value=True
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

        if include_hierarchy:
            # Retrieve the full result hierarchy for the submission: the submission
            # itself (with its own analyses), its parent sample, and - for archive/
            # dropper submissions - every child sample with its own submissions and
            # analyses, all under one consistent structure.
            hierarchy = vmray.get_submission_hierarchy(submission_id)
            submission = hierarchy["submission"] if hierarchy else None
        else:
            # Retrieve submission info with given submission_id
            submission = vmray.get_submission(submission_id)
            if submission is not None:
                submission = vmray.parse_submission(submission)
            hierarchy = None

        if submission is not None:
            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_COMPLETED

            # human readable message, showed in UI as the action result
            child_count = len(hierarchy["children"]) if hierarchy else 0
            output_message = "Submission info retrieved successfully for %s%s" % (
                submission_id,
                " (with %d child sample(s))" % child_count if child_count else "",
            )

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = True

            # Adding submission result to result json. When INCLUDE_HIERARCHY is
            # enabled, "submission_hierarchy" carries the complete parent/child
            # sample+submission+analysis tree for subsequent playbook steps.
            result_json = {"submission": submission}
            if hierarchy is not None:
                result_json["submission_hierarchy"] = hierarchy
            siemplify.result.add_result_json(json.dumps(result_json))

            if create_insight:
                siemplify.LOGGER.info("Creating compact VMRay summary insight for the case.")

                try:
                    siemplify.create_case_insight(
                        triggered_by=INTEGRATION_NAME,
                        title="VMRay Summary for Submission %s" % submission_id,
                        content=prepare_summary_for_insight(submission, hierarchy),
                        entity_identifier="",
                        severity=1,
                        insight_type=InsightType.General,
                    )
                except Exception as err:
                    message = "Summary insight creation failed. Error: %s" % err
                    siemplify.LOGGER.error(message)
                    output_message += " WARNING: %s" % message

            siemplify.LOGGER.info("%s action finished successfully." % GET_SUBMISSION_RESULT_SCRIPT_NAME)
        else:
            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_FAILED

            # human readable message, showed in UI as the action result
            output_message = f"Submission {submission_id} couldn't be retrieved from VMRay."

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = False

            siemplify.LOGGER.info("%s action failed." % GET_SUBMISSION_RESULT_SCRIPT_NAME)
    except Exception as err:
        # used to flag back to siemplify system, the action final status
        status = EXECUTION_STATE_FAILED

        # human readable message, showed in UI as the action result
        output_message = f"Submission {submission_id} couldn't be retrieved from VMRay. Error: {err}"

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
