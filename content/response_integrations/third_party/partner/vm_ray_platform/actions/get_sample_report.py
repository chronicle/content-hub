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

import contextlib
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from soar_sdk.SiemplifyDataModel import InsightType
from TIPCommon.base.action import Action, ExecutionState

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import CASE_WALL_ATTACHMENT_PREFIX, GET_SAMPLE_REPORT_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import binary_to_base64, validate_integer_param
from ..core.vmray_api_manager import VMRay

if TYPE_CHECKING:
    from TIPCommon.types import Entity, SingleJson


def prepare_report_for_insight(sample_id: str, sample_data: SingleJson | None) -> str:
    """Build the Case Wall insight for a sample report.

    The insight shows the verdict and VTI score, detections, SHA256 and a link to the
    full report in VMRay. The PDF itself is attached to the Case Wall separately, so
    this insight only points the analyst at the key facts.

    Args:
        sample_id: Id value of the sample.
        sample_data: Dict as returned by VMRay.parse_sample_data(), or None if the
            sample summary couldn't be retrieved.

    Returns:
        HTML content of the insight.
    """
    sample_data = sample_data or {}
    verdict = (sample_data.get("sample_verdict") or "not_available").lower()
    severity = sample_data.get("sample_severity")

    parts: list[str] = [
        insight.title("VMRay Sample Report", f"Sample {sample_id}"),
        insight.hero(
            verdict,
            sample_data.get("sample_vti_score"),
            insight.HeroOptions(
                score_label="VTI Score",
                badges=[(f"Severity: {severity}", insight.verdict_color(severity))] if severity else None,
            ),
        ),
    ]
    if sample_data:
        parts.append(insight.chips("Threat Names", sample_data.get("sample_threat_names"), "danger"))
        parts.append(insight.chips("Classifications", sample_data.get("sample_classifications"), "neutral"))
        parts.append(insight.hash_block([("SHA256", sample_data.get("sample_sha256hash"))]))
    parts.append(insight.more_info(sample_data.get("sample_webif_url"), "View Full Report in VMRay"))
    return insight.card(*parts)


class GetSampleReport(Action):
    """Download the PDF report of a VMRay sample and attach it to the case."""

    def __init__(self) -> None:
        super().__init__(GET_SAMPLE_REPORT_SCRIPT_NAME)
        self.sample_id: str = ""
        self.create_insight: bool | None = None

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
        """Download the sample report and publish it, reporting the outcome as the action result."""
        try:
            self.sample_id = str(validate_integer_param(self.sample_id, "Sample ID"))
            self.api_client.authenticate()
            self.api_client.healthcheck()
            sample_report = self.api_client.get_sample_report(self.sample_id)
            if sample_report is None:
                self.output_message = f"No report was found for sample {self.sample_id}."
                self.result_value = False
                self.execution_state = ExecutionState.COMPLETED
                self.logger.info(f"{GET_SAMPLE_REPORT_SCRIPT_NAME} found no data.")
                return
            self._publish_report(sample_report)
        except Exception as err:
            self.output_message = f"Failed to retrieve the report of sample {self.sample_id}. Error: {err}"
            self.result_value = False
            self.execution_state = ExecutionState.FAILED
            self.logger.exception(err)

    def _publish_report(self, sample_report: bytes) -> None:
        """Attach the report to the result and case wall, optionally add an insight, and set the outcome."""
        # Keep the action-result attachment for inline viewing from the
        # action's own result tab (base64-encoded, as before).
        self.soar_action.result.add_attachment(
            title="Sample PDF Report",
            filename=f"sample_{self.sample_id}.pdf",
            file_contents=binary_to_base64(sample_report),
        )

        warning = self._attach_to_case_wall(sample_report)
        if self.create_insight:
            warning = self._create_report_insight(warning)

        self.execution_state = ExecutionState.COMPLETED
        self.output_message = f"Sample report retrieved successfully for {self.sample_id}"
        if warning:
            self.output_message += f" WARNING: {warning}"
        self.result_value = True
        self.logger.info(f"{GET_SAMPLE_REPORT_SCRIPT_NAME} action finished successfully.")

    def _attach_to_case_wall(self, sample_report: bytes) -> str | None:
        """Attach the PDF to the Case Wall regardless of CREATE_INSIGHT.

        Args:
            sample_report: Raw PDF bytes.

        Returns:
            The error message if the attachment failed, otherwise None.
        """
        attachment_error: str | None = None
        tmp_file_path = (
            Path(tempfile.mkdtemp(prefix="vmray_sample_report_"))
            / f"{CASE_WALL_ATTACHMENT_PREFIX}sample_{self.sample_id}.pdf"
        )
        try:
            tmp_file_path.write_bytes(sample_report)
            result = self.soar_action.add_attachment(
                str(tmp_file_path), description=f"PDF report for sample {self.sample_id}", is_favorite=True
            )
            self.logger.info(f"Result of add_attachment function {result}")
        except Exception as err:
            attachment_error = f"Failed to attach PDF report to the case. Error: {err}"
            self.logger.error(attachment_error)
        finally:
            with contextlib.suppress(OSError):
                tmp_file_path.unlink()
            with contextlib.suppress(OSError):
                tmp_file_path.parent.rmdir()
        return attachment_error

    def _create_report_insight(self, warning: str | None) -> str | None:
        """Create the case insight for the report.

        Args:
            warning: Warning accumulated so far, if any.

        Returns:
            The warning, extended with the insight failure when creation failed.
        """
        self.logger.info("Creating case insight for PDF report.")
        try:
            message = prepare_report_for_insight(self.sample_id, self._fetch_sample_data())
            self.soar_action.create_case_insight(
                triggered_by=INTEGRATION_NAME,
                title=f"VMRay PDF Report for Sample {self.sample_id}",
                content=message,
                entity_identifier="",
                severity=1,
                insight_type=InsightType.General,
            )
        except Exception as err:
            message = f"Insight creation failed. Error: {err}"
            self.logger.error(message)
            return ((warning + " | ") if warning else "") + message
        return warning

    def _fetch_sample_data(self) -> SingleJson | None:
        """Fetch the parsed sample summary, or None when it can't be retrieved."""
        try:
            return self.api_client.parse_sample_data(self.api_client.get_sample(self.sample_id, sample_id=True))
        except Exception as err:
            self.logger.error(f"Couldn't retrieve sample summary for insight: {err}")
            return None


def main() -> None:
    """Run the Get Sample Report action."""
    GetSampleReport().run()


if __name__ == "__main__":
    main()
