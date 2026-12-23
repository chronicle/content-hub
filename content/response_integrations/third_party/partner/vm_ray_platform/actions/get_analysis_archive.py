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

from typing import TYPE_CHECKING

from TIPCommon.base.action import Action, ExecutionState

# Import conntector related libraries
from ..core.conf import GET_ANALYSIS_ARCHIVE_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import binary_to_base64, build_analysis_archive_download_url, validate_integer_param
from ..core.vmray_api_manager import VMRay

if TYPE_CHECKING:
    from TIPCommon.types import Entity

MISSING_IDS_MESSAGE: str = "One of 'Sample ID' or 'Analysis ID' parameter must be set to run this action."
MAX_ATTACHMENT_SIZE_MB: int = 5


class GetAnalysisArchive(Action):
    """Retrieve the analysis archive of an analysis, or of the latest suitable analysis of a sample."""

    def __init__(self) -> None:
        super().__init__(GET_ANALYSIS_ARCHIVE_SCRIPT_NAME)
        self.sample_id: str | None = None
        self.analysis_id: str | None = None

    def _extract_action_parameters(self) -> None:
        """Read the integration and action parameters."""
        soar = self.soar_action
        VMRayConfig.API_KEY = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
        )
        VMRayConfig.URL = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
        )
        VMRayConfig.SSL_VERIFY = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME,
            param_name="Verify SSL",
            input_type=bool,
            is_mandatory=True,
            print_value=True,
        )
        self.sample_id = soar.extract_action_param(
            param_name="Sample ID", input_type=str, is_mandatory=False, print_value=True
        )
        self.analysis_id = soar.extract_action_param(
            param_name="Analysis ID", input_type=str, is_mandatory=False, print_value=True
        )

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _fail(self, message: str) -> None:
        """Record a failed outcome."""
        self.output_message = message
        self.result_value = False
        self.execution_state = ExecutionState.FAILED

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Validate the IDs, then retrieve the archive by Analysis ID or Sample ID."""
        is_analysis_id_set = bool(self.analysis_id)
        is_sample_id_set = bool(self.sample_id)

        if not is_sample_id_set and not is_analysis_id_set:
            self.logger.info(f"{GET_ANALYSIS_ARCHIVE_SCRIPT_NAME} action failed.")
            self._fail(MISSING_IDS_MESSAGE)
            return

        try:
            if is_sample_id_set:
                self.sample_id = str(validate_integer_param(self.sample_id, "Sample ID"))
            if is_analysis_id_set:
                self.analysis_id = str(validate_integer_param(self.analysis_id, "Analysis ID"))
            self.api_client.authenticate()
            self.api_client.healthcheck()

            if is_analysis_id_set:
                self._report_archive(self.analysis_id)
            else:
                self._retrieve_by_sample()
        except Exception as err:
            target = f"analysis {self.analysis_id}" if is_analysis_id_set else f"sample {self.sample_id}"
            self.logger.exception(err)
            self._fail(f"Error occurred when retrieving analysis archive for {target}. Error: {err}")

    def _retrieve_by_sample(self) -> None:
        """Find the latest suitable submission of the sample and report the archive of its first analysis."""
        vmray = self.api_client
        sample_submissions = vmray.get_sample_submissions(self.sample_id, strict=True)

        if sample_submissions is None:
            self.logger.info(f"{GET_ANALYSIS_ARCHIVE_SCRIPT_NAME} action failed.")
            self._fail(f"No submission was found for sample {self.sample_id}")
            return

        last_submission = None
        for submission in sample_submissions:
            if submission["submission_finished"] and submission["submission_verdict"] in vmray.config.SELECTED_VERDICTS:
                last_submission = submission
                break

        if last_submission is None:
            self.logger.info(f"{GET_ANALYSIS_ARCHIVE_SCRIPT_NAME} action failed.")
            self._fail(f"No suitable submission was found for sample {self.sample_id}")
            return

        submission_id = last_submission["submission_id"]
        sample_analyses = vmray.get_submission_analyses(submission_id, strict=True)

        if not sample_analyses:
            self.logger.info(f"{GET_ANALYSIS_ARCHIVE_SCRIPT_NAME} action failed.")
            self._fail(f"No analyses was found for submission {submission_id}")
            return

        self._report_archive(sample_analyses[0]["analysis_id"])

    def _report_archive(self, analysis_id: str | int) -> None:
        """Retrieve the archive, add the download link and attach it when it is small enough."""
        vmray = self.api_client
        analysis_archive = vmray.get_analysis_archive(analysis_id, strict=True)

        if analysis_archive is None:
            self.logger.error(f"{GET_ANALYSIS_ARCHIVE_SCRIPT_NAME} action finished with error.")
            self._fail(f"Error occurred when retrieving analysis archive for analysis {analysis_id}")
            return

        result = self.soar_action.result
        result.add_link(
            "Download Analysis Archive",
            build_analysis_archive_download_url(
                vmray.config.URL, vmray.config.ANALYSIS_ARCHIVE_DOWNLOAD_URL % analysis_id
            ),
        )

        output_message = f"Analysis archive retrieved successfully for {analysis_id}."
        if len(analysis_archive) / 1_000_000 < MAX_ATTACHMENT_SIZE_MB:
            result.add_attachment(
                title="Analysis Archive",
                filename="analysis_archive_%s.zip" % analysis_id,
                file_contents=binary_to_base64(analysis_archive),
            )
        else:
            output_message += " But file size is bigger than 5MB."

        self.output_message = output_message
        self.result_value = True
        self.execution_state = ExecutionState.COMPLETED
        self.logger.info(f"{GET_ANALYSIS_ARCHIVE_SCRIPT_NAME} action finished successfully.")


def main() -> None:
    """Run the Get Analysis Archive action."""
    GetAnalysisArchive().run()


if __name__ == "__main__":
    main()
