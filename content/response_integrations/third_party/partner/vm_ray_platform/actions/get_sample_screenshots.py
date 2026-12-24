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
"""VMRay - Get Sample Screenshots

Downloads the screenshots archive (zip) for a given Analysis ID - or for every
analysis of a Submission ID, including child analyses of archive/dropper
submissions - and attaches the zip archive itself to the Case Wall, labeled
with its sample_id and analysis_id. The individual screenshot images inside
the archive are extracted in memory only (not attached separately) so they
can be embedded as base64 data URIs in an HTML Case Wall insight (Create Insight).
"""

from __future__ import annotations

import contextlib
import tempfile
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

from soar_sdk.SiemplifyDataModel import InsightType
from TIPCommon.base.action import Action, ExecutionState

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import (
    CASE_WALL_ATTACHMENT_PREFIX,
    COMMON_ACTION_ERROR_MESSAGE,
    GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME,
    INTEGRATION_NAME,
    VMRayConfig,
)
from ..core.utils_manager import (
    binary_to_base64,
    extract_zip_images,
    get_image_mime_type,
    validate_optional_integer_param,
)
from ..core.vmray_api_manager import VMRay
from ..core.vmray_exceptions import (
    AnalysisNotFoundException,
    InvalidIntegerException,
    NoScreenshotsAvailableException,
)

if TYPE_CHECKING:
    from TIPCommon.types import Entity

# Hard cap on how many images get base64-embedded (insight content has a
# practical size limit on the platform) - everything still gets attached to
# the Case Wall as a file regardless of this cap.
MAX_EMBEDDED_IMAGES: int = 20


class AnalysisRef(TypedDict):
    """An analysis to fetch screenshots for."""

    analysis_id: int | None
    sample_id: int | None


class ScreenshotEntry(TypedDict):
    """One screenshot image prepared for the inline HTML insight."""

    sample_id: int | None
    analysis_id: int | None
    filename: str
    mime_type: str
    base64: str


def prepare_screenshots_for_insight(screenshot_entries: list[ScreenshotEntry], total_image_count: int) -> str:
    """Build the Case Wall insight gallery for the screenshots.

    Each screenshot is a collapsed row (native <details>/<summary>, no JavaScript)
    captioned with its sample_id / analysis_id / filename; its base64 image only
    shows once the row is expanded. All rows sit in a vertically scrolling strip
    so a long list of screenshots does not blow out the Case Wall.

    Args:
        screenshot_entries: Entries already capped to MAX_EMBEDDED_IMAGES.
        total_image_count: Total number of images actually attached, which may be
            larger than the number of entries once the embed cap kicks in.

    Returns:
        The HTML content.
    """
    note = ""
    if total_image_count > len(screenshot_entries):
        note = insight.note(
            "Showing %d of %d screenshot(s) below (embed limit reached) - "
            "see the Case Wall attachments for the rest." % (len(screenshot_entries), total_image_count)
        )

    rows = "".join(
        insight.collapsible_image(
            "sample_id=%s \u00b7 analysis_id=%s \u00b7 %s"
            % (entry["sample_id"], entry["analysis_id"], entry["filename"]),
            entry["mime_type"],
            entry["base64"],
        )
        for entry in screenshot_entries
    )

    return insight.card(
        insight.title(
            "VMRay Screenshots", "%d screenshot%s" % (total_image_count, "" if total_image_count == 1 else "s")
        ),
        note,
        insight.scroll_box(rows),
    )


class GetSampleScreenshots(Action):
    """Download the screenshots archive of an analysis, or of every analysis of a submission."""

    def __init__(self) -> None:
        super().__init__(GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME)
        self.analysis_id_raw: str = ""
        self.submission_id_raw: str = ""
        self.attach_zip_archive: bool = True
        self.create_insight: bool = False
        # Only populated (capped to MAX_EMBEDDED_IMAGES) when Create Insight is
        # on - there is no reason to hold the bytes in memory for nothing.
        self.screenshot_entries: list[ScreenshotEntry] | None = None

    def _extract_action_parameters(self) -> None:
        """Read the integration and action parameters (whitespace is trimmed before validation)."""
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
        # Either Analysis ID (single analysis) or Submission ID (every analysis of
        # the submission, including child analyses) must be given.
        self.analysis_id_raw = soar.extract_action_param(
            param_name="Analysis ID", input_type=str, default_value="", is_mandatory=False, print_value=True
        )
        self.submission_id_raw = soar.extract_action_param(
            param_name="Submission ID", input_type=str, default_value="", is_mandatory=False, print_value=True
        )
        self.attach_zip_archive = soar.extract_action_param(
            param_name="Attach ZIP Archive", input_type=bool, default_value=True, is_mandatory=False, print_value=True
        )
        self.create_insight = soar.extract_action_param(
            param_name="Create Insight", input_type=bool, default_value=False, is_mandatory=False, print_value=True
        )

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Validate the IDs, fetch the screenshots and report the outcome."""
        self.execution_state = ExecutionState.FAILED
        self.result_value = False
        self.output_message = ""
        name = GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME

        try:
            if not self.analysis_id_raw and not self.submission_id_raw:
                raise InvalidIntegerException("Please provide either 'Analysis ID' or 'Submission ID'.")

            analysis_id = validate_optional_integer_param(self.analysis_id_raw, "Analysis ID")
            submission_id = validate_optional_integer_param(self.submission_id_raw, "Submission ID")

            self.api_client.authenticate()
            self.api_client.healthcheck()

            self._process_analyses(self._resolve_analyses(analysis_id, submission_id))
            self.logger.info(f"{name} action finished.")
        except (InvalidIntegerException, AnalysisNotFoundException) as err:
            self.execution_state = ExecutionState.FAILED
            self.result_value = False
            self.output_message = str(err)
            self.logger.error(f"{name} action failed. Reason: {err}")
        except Exception as err:
            self.execution_state = ExecutionState.FAILED
            self.result_value = False
            self.output_message = COMMON_ACTION_ERROR_MESSAGE % (name, err)
            self.logger.exception(err)

    def _resolve_analyses(self, analysis_id: int | None, submission_id: int | None) -> list[AnalysisRef]:
        """Resolve the analyses to fetch screenshots for.

        When a Submission ID is given, every analysis belonging to the submission
        (including child analyses of an archive/dropper submission) is processed.

        Args:
            analysis_id: A single Analysis ID, or None.
            submission_id: A Submission ID, or None.

        Returns:
            The analysis and sample IDs to process.
        """
        if submission_id is not None:
            analyses = self.api_client.get_submission_analyses(submission_id, strict=True) or []
            return [
                {"analysis_id": analysis["analysis_id"], "sample_id": analysis.get("analysis_sample_id")}
                for analysis in analyses
            ]

        analysis = self.api_client.get_analysis(analysis_id)
        return [{"analysis_id": analysis_id, "sample_id": analysis.get("analysis_sample_id")}]

    def _process_analyses(self, analyses: list[AnalysisRef]) -> None:
        """Fetch the screenshots of every analysis and set the outcome."""
        total_images = 0
        errors: list[str] = []
        self.screenshot_entries = [] if self.create_insight else None

        for analysis in analyses:
            image_count, error = self._attach_screenshots_for_analysis(analysis)
            total_images += image_count
            if error:
                self.logger.error(error)
                errors.append(error)

        if total_images > 0:
            self.execution_state = ExecutionState.COMPLETED
            self.result_value = True
            self.output_message = "Found %d screenshot(s) from %d analysis(es)." % (total_images, len(analyses))
            if self.create_insight:
                insight_error = self._create_case_insight(total_images)
                if insight_error:
                    errors.append(insight_error)
        else:
            self.execution_state = ExecutionState.FAILED
            self.result_value = False
            self.output_message = "No screenshots could be found for any of the %d analysis(es)." % len(analyses)

        if errors:
            self.output_message += " Issues: " + " | ".join(errors)

    def _create_case_insight(self, total_images: int) -> str | None:
        """Create the HTML insight with the inline screenshots.

        Returns:
            An error message when the insight could not be created, otherwise None.
        """
        self.logger.info("Creating case insight with inline screenshot(s).")
        try:
            self.soar_action.create_case_insight(
                triggered_by=INTEGRATION_NAME,
                title="VMRay Screenshots",
                content=prepare_screenshots_for_insight(self.screenshot_entries, total_images),
                entity_identifier="",
                severity=1,
                insight_type=InsightType.General,
            )
        except Exception as err:
            message = "Insight creation failed. Error: %s" % err
            self.logger.error(message)
            return message
        return None

    def _attach_screenshots_for_analysis(self, analysis: AnalysisRef) -> tuple[int, str | None]:
        """Download the screenshots zip of one analysis, attach it and collect its images.

        Only the zip archive is attached to the Case Wall (not one file per image);
        the images are extracted in memory to count them and, up to
        MAX_EMBEDDED_IMAGES across the whole action, to embed them in the insight.

        Returns:
            The image count and an error, which is None on success or a short reason
            why the screenshots of this analysis could not be processed.
        """
        analysis_id = analysis["analysis_id"]
        try:
            screenshots_archive = self.api_client.get_analysis_screenshots(analysis_id)
        except (AnalysisNotFoundException, NoScreenshotsAvailableException) as err:
            return 0, str(err)

        label = "sample_id=%s analysis_id=%s" % (analysis["sample_id"], analysis_id)
        try:
            images = extract_zip_images(screenshots_archive)
        except zipfile.BadZipFile as err:
            return 0, "Screenshots archive for %s is not a valid zip file: %s" % (label, err)

        if self.attach_zip_archive and images:
            self._attach_zip(screenshots_archive, analysis_id, label)

        for filename, image_bytes in images:
            self._collect_entry(analysis, filename, image_bytes)

        if not images:
            return 0, "No screenshot images were found for %s." % label

        return len(images), None

    def _attach_zip(self, screenshots_archive: bytes, analysis_id: int | None, label: str) -> None:
        """Write the zip archive to a temporary file and attach it to the Case Wall."""
        tmp_dir = Path(tempfile.mkdtemp(prefix="vmray_screenshots_"))
        zip_path = tmp_dir / f"{CASE_WALL_ATTACHMENT_PREFIX}screenshots_{analysis_id}.zip"
        try:
            zip_path.write_bytes(screenshots_archive)
            self.soar_action.add_attachment(
                str(zip_path), description="Screenshots archive (%s)" % label, is_favorite=False
            )
        except Exception as err:
            self.logger.error("Failed to attach screenshots archive for %s. Error: %s" % (label, err))
        finally:
            with contextlib.suppress(OSError):
                zip_path.unlink()
            with contextlib.suppress(OSError):
                tmp_dir.rmdir()

    def _collect_entry(self, analysis: AnalysisRef, filename: str, image_bytes: bytes) -> None:
        """Collect one image for the inline insight while the embed cap allows."""
        entries = self.screenshot_entries
        if entries is not None and len(entries) < MAX_EMBEDDED_IMAGES:
            entries.append({
                "sample_id": analysis["sample_id"],
                "analysis_id": analysis["analysis_id"],
                "filename": filename,
                "mime_type": get_image_mime_type(filename),
                "base64": binary_to_base64(image_bytes),
            })


def main() -> None:
    """Run the Get Sample Screenshots action."""
    GetSampleScreenshots().run()


if __name__ == "__main__":
    main()
