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

from ..core import insight_utils as insight
from ..core.conf import GET_SUBMISSION_RESULT_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import validate_integer_param
from ..core.vmray_api_manager import VMRay

if TYPE_CHECKING:
    from TIPCommon.types import Entity, SingleJson

MAX_CHILD_SAMPLES_SHOWN: int = 10


def _build_hero(submission: SingleJson, verdict: str, severity: str | None) -> str:
    """Build the verdict and score hero block."""
    return insight.hero(
        verdict,
        submission.get("submission_score"),
        insight.HeroOptions(
            score_label="Score",
            badges=[("Severity: %s" % severity, insight.verdict_color(severity))] if severity else None,
        ),
    )


def _build_tiles(submission: SingleJson, sample: SingleJson, children: list[SingleJson]) -> str:
    """Build the key-facts tiles."""
    analyses = submission.get("analyses") or []
    vti_score = sample.get("sample_vti_score")
    return insight.tiles([
        ("Submission ID", submission.get("submission_id")),
        ("Sample ID", submission.get("submission_sample_id") or sample.get("sample_id")),
        ("VTI Score", "%s / 100" % vti_score if vti_score is not None else None),
        ("Submitted", submission.get("submission_created")),
        ("Finished", "Yes" if submission.get("submission_finished") else None),
        ("Analyses", insight.count_summary(analyses, lambda a: a.get("status"))),
        ("Analysis Verdicts", insight.count_summary(analyses, lambda a: a.get("verdict"))),
        ("Child Samples", insight.count_summary(children, lambda c: (c.get("sample") or {}).get("sample_verdict"))),
    ])


def _build_analyses_parts(analyses: list[SingleJson]) -> list[str]:
    """Build the analyses section, or nothing when no analysis ran."""
    if not analyses:
        return []
    has_status = any(a.get("status") for a in analyses)
    headers = ["Analysis ID"] + (["Status"] if has_status else []) + ["Verdict"]
    rows = [
        [insight.esc(a.get("analysis_id"))]
        + ([insight.esc(a.get("status") or "-")] if has_status else [])
        + [insight.verdict_text(a.get("verdict"))]
        for a in analyses
    ]
    return [
        insight.section_title("Analyses", "%d" % len(analyses)),
        insight.data_table(headers, rows, nowrap_cols=(0,)),
    ]


def _build_child_row(node: SingleJson) -> list[str]:
    """Build one table row for a child sample node."""
    child = node.get("sample") or {}
    sha256 = child.get("sample_sha256hash")
    detections = insight.join_values(
        (child.get("sample_threat_names") or []) + (child.get("sample_classifications") or [])
    )
    return [
        insight.verdict_text(child.get("sample_verdict")),
        insight.link(child.get("sample_webif_url"), child.get("sample_id")),
        insight.esc("%s / 100" % child["sample_vti_score"]) if child.get("sample_vti_score") is not None else "-",
        insight.code(sha256[:16] + "...") if sha256 else "-",
        insight.esc(detections) if detections else "-",
    ]


def _build_children_parts(children: list[SingleJson]) -> list[str]:
    """Build the child samples section, or nothing when there are no children."""
    if not children:
        return []
    shown = children[:MAX_CHILD_SAMPLES_SHOWN]
    rows = [_build_child_row(node) for node in shown]
    parts = [
        insight.section_title("Child Samples", "%d" % len(children)),
        insight.data_table(["Verdict", "Sample", "VTI", "SHA256", "Detections"], rows, nowrap_cols=(0, 1, 2)),
    ]
    if len(children) > len(shown):
        parts.append(insight.note("+%d more child sample(s) in VMRay" % (len(children) - len(shown))))
    return parts


def prepare_summary_for_insight(submission: SingleJson | None, hierarchy: SingleJson | None) -> str:
    """Build the Case Wall summary card for the submission.

    Shows verdict and score, key facts, detections, hashes, the analyses that ran and the
    child samples, plus a link to the full result in VMRay. Meant to be the one card an
    analyst looks at first, before the detailed output of the other VMRay actions.

    Args:
        submission: The parsed submission dict.
        hierarchy: The dict returned by VMRay.get_submission_hierarchy(), or None.

    Returns:
        The HTML content of the insight.
    """
    submission = submission or {}
    sample = (hierarchy or {}).get("sample") or {}
    analyses = submission.get("analyses") or []
    children = (hierarchy or {}).get("children") or []

    verdict = (submission.get("submission_verdict") or sample.get("sample_verdict") or "not_available").lower()
    severity = submission.get("submission_severity") or sample.get("sample_severity")
    webif_url = submission.get("submission_webif_url") or sample.get("sample_webif_url")
    subject = submission.get("submission_original_filename") or submission.get("submission_original_url")

    parts = [
        insight.title("VMRay Submission Summary", subject),
        _build_hero(submission, verdict, severity),
        _build_tiles(submission, sample, children),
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
    parts.extend(_build_analyses_parts(analyses))
    parts.extend(_build_children_parts(children))
    parts.append(insight.more_info(webif_url, "View Full Result in VMRay"))
    return insight.card(*parts)


class GetSubmissionResult(Action):
    """Retrieve the result of a VMRay submission, optionally with its sample hierarchy."""

    def __init__(self) -> None:
        super().__init__(GET_SUBMISSION_RESULT_SCRIPT_NAME)
        self.submission_id: str = ""
        self.include_hierarchy: bool = True
        self.create_insight: bool = True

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
        self.submission_id = soar.extract_action_param(
            param_name="Submission ID", input_type=str, is_mandatory=True, print_value=True
        )
        self.include_hierarchy = soar.extract_action_param(
            param_name="Include Hierarchy", input_type=bool, default_value=True, is_mandatory=False, print_value=True
        )
        self.create_insight = soar.extract_action_param(
            param_name="Create Insight", input_type=bool, default_value=True, is_mandatory=False, print_value=True
        )
        VMRayConfig.API_KEY = api_key
        VMRayConfig.URL = url
        VMRayConfig.SSL_VERIFY = ssl_verify

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _fetch(self) -> tuple[SingleJson | None, SingleJson | None]:
        """Retrieve the submission and, when requested, its full sample hierarchy."""
        if self.include_hierarchy:
            # The full result hierarchy: the submission itself (with its own analyses), its parent
            # sample, and - for archive/dropper submissions - every child sample with its own
            # submissions and analyses, all under one consistent structure.
            hierarchy = self.api_client.get_submission_hierarchy(self.submission_id)
            return (hierarchy["submission"] if hierarchy else None), hierarchy

        submission = self.api_client.get_submission(self.submission_id)
        if submission is not None:
            submission = self.api_client.parse_submission(submission)
        return submission, None

    def _create_insight(self, submission: SingleJson, hierarchy: SingleJson | None) -> None:
        """Create the summary insight, appending a warning to the output message if that fails."""
        self.logger.info("Creating compact VMRay summary insight for the case.")
        try:
            self.soar_action.create_case_insight(
                triggered_by=INTEGRATION_NAME,
                title="VMRay Summary for Submission %s" % self.submission_id,
                content=prepare_summary_for_insight(submission, hierarchy),
                entity_identifier="",
                severity=1,
                insight_type=InsightType.General,
            )
        except Exception as err:
            message = "Summary insight creation failed. Error: %s" % err
            self.logger.error(message)
            self.output_message += " WARNING: %s" % message

    def _report_submission(self, submission: SingleJson, hierarchy: SingleJson | None) -> None:
        """Report the retrieved submission as the action result."""
        self.execution_state = ExecutionState.COMPLETED
        child_count = len(hierarchy["children"]) if hierarchy else 0
        self.output_message = "Submission info retrieved successfully for %s%s" % (
            self.submission_id,
            " (with %d child sample(s))" % child_count if child_count else "",
        )
        self.result_value = True

        # When INCLUDE_HIERARCHY is enabled, "submission_hierarchy" carries the complete
        # parent/child sample+submission+analysis tree for subsequent playbook steps.
        result_json: SingleJson = {"submission": submission}
        if hierarchy is not None:
            result_json["submission_hierarchy"] = hierarchy
        self.soar_action.result.add_result_json(json.dumps(result_json))

        if self.create_insight:
            self._create_insight(submission, hierarchy)
        self.logger.info("%s action finished successfully." % GET_SUBMISSION_RESULT_SCRIPT_NAME)

    def _fail(self, message: str) -> None:
        """Mark the action as failed with the given message."""
        self.output_message = message
        self.result_value = False
        self.execution_state = ExecutionState.FAILED

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Retrieve the submission result and report it."""
        try:
            self.submission_id = str(validate_integer_param(self.submission_id, "Submission ID"))
            self.api_client.authenticate()
            self.api_client.healthcheck()
            submission, hierarchy = self._fetch()

            if submission is not None:
                self._report_submission(submission, hierarchy)
            else:
                self._fail(f"Submission {self.submission_id} couldn't be retrieved from VMRay.")
                self.logger.info("%s action failed." % GET_SUBMISSION_RESULT_SCRIPT_NAME)
        except Exception as err:
            self._fail(f"Submission {self.submission_id} couldn't be retrieved from VMRay. Error: {err}")
            self.logger.exception(err)


def main() -> None:
    """Run the Get Submission Result action."""
    GetSubmissionResult().run()


if __name__ == "__main__":
    main()
