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

# Import built-in libraries
import os
import tempfile
import zipfile

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

# Import Siemplify libraries
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import InsightType
from soar_sdk.SiemplifyUtils import output_handler

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import COMMON_ACTION_ERROR_MESSAGE, GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import binary_to_base64, extract_zip_images, get_image_mime_type, validate_integer_param
from ..core.vmray_api_manager import VMRay
from ..core.vmray_exceptions import (
    AnalysisNotFoundException,
    InvalidIntegerException,
    NoScreenshotsAvailableException,
)

# Hard cap on how many images get base64-embedded (insight content has a
# practical size limit on the platform) - everything still gets attached to
# the Case Wall as a file regardless of this cap.
MAX_EMBEDDED_IMAGES = 20


def resolve_analyses(vmray, analysis_id, submission_id):
    """
    Resolve the list of {analysis_id, sample_id} dicts to fetch screenshots for.
    :param vmray: VMRay API manager instance
    :param analysis_id: single Analysis ID (int) or None
    :param submission_id: Submission ID (int) or None - when given, every
        analysis belonging to the submission (including child analyses of an
        archive/dropper submission) is processed
    :return: list of {"analysis_id": int, "sample_id": int or None} dicts
    """
    if submission_id is not None:
        analyses = vmray.get_submission_analyses(submission_id) or []
        return [
            {"analysis_id": analysis["analysis_id"], "sample_id": analysis.get("analysis_sample_id")}
            for analysis in analyses
        ]

    analysis = vmray.get_analysis(analysis_id)
    return [{"analysis_id": analysis_id, "sample_id": analysis.get("analysis_sample_id")}]


def attach_screenshots_for_analysis(siemplify, vmray, analysis_id, sample_id, attach_zip_archive, collect_entries):
    """
    Download the screenshots zip archive of one analysis and attach it to the
    Case Wall (optionally), then extract the individual screenshot images in
    memory to count them and collect them for the inline HTML insight.
    Individual images are NOT attached to the Case Wall - only the zip archive
    is, to avoid cluttering the case with one file per screenshot.
    :param collect_entries: list to append {"sample_id", "analysis_id", "filename",
        "mime_type", "base64"} dicts to, one per image, for building the inline
        HTML insight. Only the first MAX_EMBEDDED_IMAGES images (across the
        whole action) are base64-encoded; this function stops appending once
        that cap is hit.
    :return: (image_count, error) - error is None on success, or a short
        human-readable reason why this analysis' screenshots could not be
        processed (analysis not found / no screenshots / invalid archive)
    """
    try:
        screenshots_archive = vmray.get_analysis_screenshots(analysis_id)
    except AnalysisNotFoundException as err:
        return 0, str(err)
    except NoScreenshotsAvailableException as err:
        return 0, str(err)

    label = "sample_id=%s analysis_id=%s" % (sample_id, analysis_id)
    tmp_dir = tempfile.mkdtemp(prefix="vmray_screenshots_")
    image_count = 0

    try:
        try:
            images = extract_zip_images(screenshots_archive)
        except zipfile.BadZipFile as err:
            return 0, "Screenshots archive for %s is not a valid zip file: %s" % (label, err)

        if attach_zip_archive and images:
            zip_path = os.path.join(tmp_dir, "screenshots_%s.zip" % analysis_id)
            try:
                with open(zip_path, "wb") as file_object:
                    file_object.write(screenshots_archive)
                siemplify.add_attachment(zip_path, description="Screenshots archive (%s)" % label, is_favorite=False)
            except Exception as err:
                siemplify.LOGGER.error("Failed to attach screenshots archive for %s. Error: %s" % (label, err))
            finally:
                try:
                    os.remove(zip_path)
                except OSError:
                    pass

        for filename, image_bytes in images:
            image_count += 1

            if collect_entries is not None and len(collect_entries) < MAX_EMBEDDED_IMAGES:
                collect_entries.append({
                    "sample_id": sample_id,
                    "analysis_id": analysis_id,
                    "filename": filename,
                    "mime_type": get_image_mime_type(filename),
                    "base64": binary_to_base64(image_bytes),
                })
    finally:
        try:
            os.rmdir(tmp_dir)
        except OSError:
            pass

    if image_count == 0:
        return 0, "No screenshot images were found for %s." % label

    return image_count, None


def prepare_screenshots_for_insight(screenshot_entries, total_image_count):
    """
    Build the Case Wall insight gallery for the screenshots. Each screenshot is a collapsed row
    (native <details>/<summary>, no JavaScript) captioned with its sample_id / analysis_id /
    filename; its base64 image only shows once the row is expanded. All rows sit in a vertically
    scrolling strip so a long list of screenshots does not blow out the Case Wall.
    :param screenshot_entries: list of {"sample_id", "analysis_id", "filename",
        "mime_type", "base64"} dicts (already capped to MAX_EMBEDDED_IMAGES)
    :param total_image_count: total number of images actually attached, which
        may be larger than len(screenshot_entries) once the embed cap kicks in
    :return: str HTML content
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


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME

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

    # Action specific parameters (whitespace is trimmed before validation).
    # Either Analysis ID (single analysis) or Submission ID (every analysis of
    # the submission, including child analyses) must be given.
    analysis_id_raw = siemplify.extract_action_param(
        param_name="Analysis ID", input_type=str, default_value="", is_mandatory=False, print_value=True
    )
    submission_id_raw = siemplify.extract_action_param(
        param_name="Submission ID", input_type=str, default_value="", is_mandatory=False, print_value=True
    )
    attach_zip_archive = siemplify.extract_action_param(
        param_name="Attach ZIP Archive", input_type=bool, default_value=True, is_mandatory=False, print_value=True
    )
    create_insight = siemplify.extract_action_param(
        param_name="Create Insight", input_type=bool, default_value=False, is_mandatory=False, print_value=True
    )

    VMRayConfig.API_KEY = api_key
    VMRayConfig.URL = url
    VMRayConfig.SSL_VERIFY = ssl_verify

    status = EXECUTION_STATE_FAILED
    result_value = False
    output_message = ""

    try:
        if not analysis_id_raw and not submission_id_raw:
            raise InvalidIntegerException("Please provide either 'Analysis ID' or 'Submission ID'.")

        analysis_id = validate_integer_param(analysis_id_raw, "Analysis ID", allow_none=True)
        submission_id = validate_integer_param(submission_id_raw, "Submission ID", allow_none=True)

        siemplify.LOGGER.info("----------------- Main - Started -----------------")

        # Initializing VMRay API Instance
        vmray = VMRay(siemplify.LOGGER, VMRayConfig)

        # Authenticating and health-checking VMRay API
        vmray.authenticate()
        vmray.healthcheck()

        analyses = resolve_analyses(vmray, analysis_id, submission_id)

        total_images = 0
        errors = []
        # Only populated (capped to MAX_EMBEDDED_IMAGES) when Create Insight is
        # on - extracting the bytes is cheap, but there's no reason to hold
        # them in memory for nothing when the insight isn't requested.
        screenshot_entries = [] if create_insight else None

        for analysis in analyses:
            image_count, error = attach_screenshots_for_analysis(
                siemplify, vmray, analysis["analysis_id"], analysis["sample_id"], attach_zip_archive, screenshot_entries
            )
            total_images += image_count
            if error:
                siemplify.LOGGER.error(error)
                errors.append(error)

        if total_images > 0:
            status = EXECUTION_STATE_COMPLETED
            result_value = True
            output_message = "Found %d screenshot(s) from %d analysis(es)." % (total_images, len(analyses))
        else:
            status = EXECUTION_STATE_FAILED
            result_value = False
            output_message = "No screenshots could be found for any of the %d analysis(es)." % len(analyses)

        if total_images > 0:
            if create_insight:
                siemplify.LOGGER.info("Creating case insight with inline screenshot(s).")

                try:
                    siemplify.create_case_insight(
                        triggered_by=INTEGRATION_NAME,
                        title="VMRay Screenshots",
                        content=prepare_screenshots_for_insight(screenshot_entries, total_images),
                        entity_identifier="",
                        severity=1,
                        insight_type=InsightType.General,
                    )
                except Exception as err:
                    message = "Insight creation failed. Error: %s" % err
                    siemplify.LOGGER.error(message)
                    errors.append(message)

        if errors:
            output_message += " Issues: " + " | ".join(errors)

        siemplify.LOGGER.info("%s action finished." % GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME)

    except InvalidIntegerException as err:
        status = EXECUTION_STATE_FAILED
        result_value = False
        output_message = str(err)
        siemplify.LOGGER.error("%s action failed. Reason: %s" % (GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME, err))

    except AnalysisNotFoundException as err:
        status = EXECUTION_STATE_FAILED
        result_value = False
        output_message = str(err)
        siemplify.LOGGER.error("%s action failed. Reason: %s" % (GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME, err))

    except Exception as err:
        status = EXECUTION_STATE_FAILED
        result_value = False
        output_message = COMMON_ACTION_ERROR_MESSAGE % (GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME, err)
        siemplify.LOGGER.exception(err)

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(
        "\n  status: %s\n  result_value: %s\n  output_message: %s" % (status, result_value, output_message)
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
