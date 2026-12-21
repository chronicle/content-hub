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
import os
import sys
import tempfile
import time

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED, EXECUTION_STATE_INPROGRESS

# Import Siemplify libraries
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import InsightType
from soar_sdk.SiemplifyUtils import output_handler

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import ANALYZER_MODE, INTEGRATION_NAME, SUBMIT_SAMPLE_SCRIPT_NAME, VMRayConfig
from ..core.utils_manager import csv_to_list, validate_integer_param
from ..core.vmray_api_manager import VMRay
from ..core.vmray_exceptions import InvalidAnalyzerModeException, InvalidIntegerException

SUPPORTED_ANALYZER_MODES = (
    ANALYZER_MODE.REPUTATION,
    ANALYZER_MODE.REPUTATION_STATIC,
    ANALYZER_MODE.REPUTATION_STATIC_DYNAMIC,
    ANALYZER_MODE.STATIC_DYNAMIC,
    ANALYZER_MODE.STATIC,
)

# Extra buffer (seconds) added on top of the VMRay analysis timeout before this
# action gives up polling a submission and reports it as timed out.
POLL_TIMEOUT_BUFFER_SECONDS = 60


def _extract_attachments_list(raw_attachments):
    """
    Normalize the (undocumented) shape of SiemplifyAction.get_attachments() response
    into a plain list of attachment metadata dicts. "caseComments"/"wall_data" are the
    top-level keys the platform's own case-wall endpoint actually returns under (confirmed
    against Google's TIPCommon.rest.soar_api.get_attachments_metadata, which the SDK's
    "Get Attachment" FileUtilities action uses); the rest are kept as a fallback for
    differently-shaped responses.
    :param raw_attachments: whatever siemplify.get_attachments() returned
    :return: list of attachment metadata dicts
    """
    if isinstance(raw_attachments, list):
        return raw_attachments

    if isinstance(raw_attachments, dict):
        for key in ("caseComments", "wall_data", "attachments", "objectsList", "items", "results"):
            value = raw_attachments.get(key)
            if isinstance(value, list):
                return value

        # id-keyed mapping ({"<id>": {...}, ...})
        if raw_attachments and all(isinstance(value, dict) for value in raw_attachments.values()):
            return list(raw_attachments.values())

    return []


def _get_attachment_id(attachment):
    """
    Best-effort lookup of the attachment identifier used by get_attachment().
    "evidenceId" is the authoritative field - it's what the platform's own attachment
    helpers pass to siemplify.get_attachment() - so it's checked first, including its
    nested caseAttachment.attachmentId form. The other keys are kept only as a fallback
    for differently-shaped attachment metadata.
    """
    case_attachment = attachment.get("caseAttachment") or {}
    if case_attachment.get("attachmentId") is not None:
        return case_attachment["attachmentId"]

    for key in ("evidenceId", "evidence_id", "id", "attachment_id", "attachmentIdentifier"):
        if attachment.get(key) is not None:
            return attachment[key]
    return None


def _get_attachment_filename(attachment):
    """Best-effort lookup of a displayable file name (with extension) for the attachment."""
    case_attachment = attachment.get("caseAttachment") or {}
    name = (
        case_attachment.get("fileName")
        or attachment.get("evidenceName")
        or attachment.get("name")
        or attachment.get("filename")
        or attachment.get("file_name")
        or "attachment"
    )
    file_type = (
        case_attachment.get("fileType")
        or attachment.get("fileType")
        or attachment.get("file_type")
        or attachment.get("extension")
        or ""
    )

    # "type" is sometimes a wall-item-type integer (e.g. 4 for an attachment), not a file
    # extension, so it's deliberately not used here to avoid mistaking it for one.
    if isinstance(file_type, str) and file_type and not name.lower().endswith(file_type.lower()):
        name = name + (file_type if file_type.startswith(".") else "." + file_type)

    return name


def _is_file_attachment(attachment):
    """
    Filter out non-attachment case wall items (comments, insights, etc.) when the
    metadata includes a wall-item "type" field. Type 4 is a file attachment; if "type"
    isn't present at all, the item is assumed to already be an attachment.
    """
    item_type = attachment.get("type")
    return item_type is None or item_type == 4


def _get_case_attachments_metadata(siemplify, case_id):
    """
    List the case's case-wall attachments.

    siemplify.get_attachments() only ever calls the legacy "Attachments?caseId={}" SDK
    endpoint. On a "one platform" (1P/Chronicle-native) backed SecOps tenant that legacy
    listing endpoint doesn't return usable data - unlike siemplify.get_attachment() (the
    per-file content download), it was never updated to route through the 1P compatibility
    shim. This is why FileUtilities' "Get Attachment" action keeps working on such tenants
    (it goes through Google's TIPCommon, which detects the 1P tenant and calls the native
    "caseComments" resource instead - see TIPCommon.rest.soar_platform_clients
    .one_platform_soar_api.OnePlatformSoarApi.get_attachments_metadata()) while plain
    siemplify.get_attachments() silently comes back empty here. Replicate that same
    native call - using only attributes SiemplifyAction already exposes, no TIPCommon
    dependency needed - and fall back to the legacy call on non-1P tenants.
    :param siemplify: instance of SiemplifyAction
    :param case_id: case identifier
    :return: whatever the platform's attachments-listing endpoint returned (parsed JSON)
    """
    if not getattr(siemplify, "_one_platform_support", False):
        return siemplify.get_attachments(case_id)

    api_root = siemplify.sdk_config.one_platform_api_root_uri_format.format("v1alpha")
    url = "%s/cases/%s/caseComments" % (api_root, case_id)
    params = {
        "$expand": "caseAttachment",
        "$filter": ("caseAttachment/fileName ne null and caseAttachment/fileType ne null and isDeleted eq false"),
    }

    siemplify.LOGGER.info("Calling native 1P attachments endpoint: GET %s" % url)
    response = siemplify.session.get(url, params=params)
    response.raise_for_status()
    return response.json()


def get_case_sample_files(siemplify, name_filters):
    """
    Fetch the current case's attachments, optionally filtered by name/extension, and
    download each matching one to a local temp file so it can be submitted to VMRay.
    :param siemplify: instance of SiemplifyAction
    :param name_filters: list of lowercase name/extension substrings to filter on (empty = no filter)
    :raise: when attachment metadata/content cannot be retrieved from Siemplify
    :return: list of (local_file_path, display_name) tuples for the matching attachments
    """
    siemplify.LOGGER.info("Fetching attachments for case %s" % siemplify.case_id)

    raw_attachments = _get_case_attachments_metadata(siemplify, siemplify.case_id)

    # The raw response can contain case data (file names, paths, authors), so it is only
    # logged at DEBUG level; INFO carries just the response type and the item counts.
    siemplify.LOGGER.debug(
        "Raw get_attachments() response (type=%s): %s"
        % (type(raw_attachments).__name__, json.dumps(raw_attachments)[:4000])
    )

    extracted = _extract_attachments_list(raw_attachments)
    siemplify.LOGGER.info("_extract_attachments_list() found %d raw item(s)." % len(extracted))

    attachments = [attachment for attachment in extracted if _is_file_attachment(attachment)]

    siemplify.LOGGER.info("Case %s has %d attachment(s)." % (siemplify.case_id, len(attachments)))

    if name_filters:
        attachments = [
            attachment
            for attachment in attachments
            if any(name_filter in _get_attachment_filename(attachment).lower() for name_filter in name_filters)
        ]
        siemplify.LOGGER.info("%d attachment(s) matched File Names filter %s" % (len(attachments), name_filters))

    sample_files = []
    tmp_dir = tempfile.mkdtemp(prefix="vmray_submit_sample_")

    for attachment in attachments:
        attachment_id = _get_attachment_id(attachment)
        display_name = _get_attachment_filename(attachment)

        if attachment_id is None:
            siemplify.LOGGER.error("Skipping attachment '%s' - couldn't determine its attachment id." % display_name)
            continue

        try:
            content = siemplify.get_attachment(attachment_id)
        except Exception as err:
            # A single broken/corrupted attachment on the case (e.g. a backend 500 from
            # legacyAttachmentData) shouldn't abort the whole action - skip it and keep
            # going with the rest.
            siemplify.LOGGER.exception(
                "Skipping attachment '%s' (id=%s) - failed to download it: %s" % (display_name, attachment_id, err)
            )
            continue

        local_file_path = os.path.join(tmp_dir, display_name)

        with open(local_file_path, "wb") as out_file:
            out_file.write(content.getvalue())

        sample_files.append((local_file_path, display_name))

    return sample_files


def prepare_sample_insight(submission, sample=None):
    """
    Build the Case Wall insight for one submitted sample file: verdict and score,
    the sample's type / created time / hashes and a link to VMRay, or - when the
    submission failed - an alert block carrying VMRay's real failure reason
    (e.g. "Incorrect archive password").

    :param submission: submission dict tracked by start_operation()/query_operation_status()
    :param sample: optional dict from insight.sample_facts(); empty when the lookup failed
    :return: str HTML content
    """
    sample = sample or {}
    ids = [("Submission ID", submission.get("submission_id")), ("Sample ID", submission.get("sample_id"))]

    if submission.get("failed"):
        reason = submission.get("error")
        if submission.get("submission_id") is None:
            # The sample never became a VMRay submission, so nothing was analysed.
            reason = (
                "%s. No submission was created in VMRay, so nothing was analysed and no analysis quota was used."
                % (str(reason or "Unknown error").rstrip("."))
            )
        return insight.card(
            insight.title("VMRay Sample Submission", submission.get("source")),
            insight.hero("failed", verdict_label="Submission Status"),
            insight.error_banner("Sample could not be submitted or analysed", reason),
            insight.tiles(ids),
        )

    verdict = str(submission.get("verdict") or "unknown").lower()
    severity = submission.get("severity")
    return insight.card(
        insight.title("VMRay Sample Submission", submission.get("source")),
        insight.hero(
            verdict,
            submission.get("score"),
            "Score",
            badges=[("Severity: %s" % severity, insight.verdict_color(severity))] if severity else None,
        ),
        insight.tiles(
            [
                ("Type", sample.get("type")),
                ("Filename", sample.get("filename") or submission.get("source")),
                ("Created", sample.get("created")),
            ]
            + ids
        ),
        insight.hash_block([
            ("MD5", sample.get("md5")),
            ("SHA1", sample.get("sha1")),
            ("SHA256", sample.get("sha256") or submission.get("sample_sha256")),
        ]),
        insight.more_info(submission.get("webif_url"), "View in VMRay"),
    )


def create_submission_insights(siemplify, vmray, submissions):
    """
    Create one Case Wall insight per submission (finished or failed). For finished
    submissions the sample is looked up once for its type, created time and hashes;
    if that lookup fails the insight is still created with what we already have.
    :return: list of "<file> (error: ...)" strings for insights that could not be created
    """
    failures = []
    for submission in submissions:
        sample = {}
        if not submission.get("failed") and submission.get("sample_id") is not None:
            try:
                sample = insight.sample_facts(vmray.get_sample(submission["sample_id"], sample_id=True))
            except Exception as err:
                siemplify.LOGGER.error("Sample lookup for %s failed: %s" % (submission.get("sample_id"), err))
        try:
            siemplify.create_case_insight(
                triggered_by=INTEGRATION_NAME,
                title="VMRay Sample Submission - %s" % submission.get("source"),
                content=prepare_sample_insight(submission, sample),
                entity_identifier="",
                severity=insight.insight_severity("failed" if submission.get("failed") else submission.get("verdict")),
                insight_type=InsightType.General,
            )
        except Exception as err:
            failures.append("%s (error: %s)" % (submission.get("source"), err))
            siemplify.LOGGER.error("Failed to create insight for %s: %s" % (submission.get("source"), err))
    return failures


def start_operation(siemplify, vmray, sample_files, archive_password, create_insight=True):
    """
    Submit given sample file(s) to the VMRay
    :param siemplify: instance of SiemplifyAction to interact Siemplify REST API
    :param vmray: instance of VMRayApiManager to interact VMRay REST API
    :param sample_files: list of (local_file_path, display_name) tuples to submit
    :param archive_password: password of the archived sample which will be submitted
    :return result_value: dict or boolean object which store submission status and result
    :return status: SiemplifyAction status to define current status of action
    :return output_message: human-readable message to define action result
    """

    siemplify.LOGGER.info("start_operation function is invoked")

    submissions = []

    for local_file_path, display_name in sample_files:
        try:
            # submit sample with file path and archive password parameters.
            # submit_sample() always returns a dict: either the submission info,
            # or {"error": "<actual VMRay failure reason>"} (e.g. "Incorrect
            # archive password") so that reason can be surfaced to the analyst
            # instead of a generic failure message.
            submission = vmray.submit_sample(local_file_path, archive_password)

            if submission.get("submission_id") is not None:
                submissions.append({
                    "source": display_name,
                    "submission_id": submission["submission_id"],
                    "sample_id": submission["sample_id"],
                    "is_finished": False,
                })
            else:
                error_message = submission.get("error", "Couldn't retrieve submission results.")
                siemplify.LOGGER.error("Couldn't submit the file: %s. Reason: %s" % (display_name, error_message))
                submissions.append({
                    "source": display_name,
                    "failed": True,
                    "error": error_message,
                })
        except Exception as err:
            siemplify.LOGGER.exception("Couldn't submit the file: %s" % display_name)
            submissions.append({
                "source": display_name,
                "failed": True,
                "error": str(err),
            })
        finally:
            try:
                os.remove(local_file_path)
            except OSError:
                pass

    succeeded = [item for item in submissions if not item.get("failed")]
    failed = [item for item in submissions if item.get("failed")]

    if succeeded:
        result_value = json.dumps({
            "is_finished": False,
            "submissions": submissions,
            "started_at": time.time(),
            "analysis_timeout": VMRayConfig.ANALYSIS_TIMEOUT,
        })
        output_message = "%d/%d file(s) submitted successfully." % (len(succeeded), len(submissions))
        status = EXECUTION_STATE_INPROGRESS
    else:
        result_value = False
        output_message = "File submission failed for all %d file(s)." % len(submissions)
        status = EXECUTION_STATE_FAILED
        if create_insight:
            for item in create_submission_insights(siemplify, vmray, submissions):
                output_message += " WARNING: Failed to create the case insight for %s." % item

    if failed:
        output_message += " Failed: " + "; ".join(
            "%s (%s)" % (item["source"], item.get("error", "unknown error")) for item in failed
        )

    return result_value, status, output_message


def query_operation_status(siemplify, vmray, result_data, create_insight=True):
    """
    Query result of every submission tracked in result_data
    :param siemplify: instance of SiemplifyAction to interact Siemplify REST API
    :param vmray: instance of VMRayApiManager to interact VMRay REST API
    :param result_data: dict object which store submissions status and result (from the iteration before)
    :return result_value: dict or boolean object which store submission status and result
    :return status: SiemplifyAction status to define current status of action
    :return output_message: human-readable message to define action result
    """

    siemplify.LOGGER.info("query_operation_status function is invoked")

    submissions = result_data["submissions"]
    still_running = False

    # Blobs written before the deadline was introduced carry no start time: no deadline then.
    started_at = result_data.get("started_at")
    analysis_timeout = result_data.get("analysis_timeout")
    poll_deadline = (
        started_at + analysis_timeout + POLL_TIMEOUT_BUFFER_SECONDS
        if started_at is not None and analysis_timeout is not None
        else None
    )

    for submission in submissions:
        if submission.get("failed") or submission.get("is_finished"):
            continue

        submission_id = submission["submission_id"]

        try:
            status, result = vmray.is_submission_finished(submission_id)

            if status is None:
                siemplify.LOGGER.error("Status check failed for submission %s." % submission_id)
                submission["failed"] = True
                submission["error"] = "Status check failed for submission %s." % submission_id
            elif status:
                siemplify.LOGGER.info("Submission %s finished." % submission_id)
                submission["is_finished"] = True
                submission["verdict"] = result["submission_verdict"]
                # Extra fields (additive) used by the Case Wall insight and available to later playbook steps.
                submission["severity"] = result.get("submission_severity")
                submission["score"] = result.get("submission_score")
                submission["webif_url"] = result.get("submission_webif_url")
                submission["sample_sha256"] = result.get("submission_sample_sha256")
            elif poll_deadline is not None and time.time() > poll_deadline:
                siemplify.LOGGER.error("Submission %s timed out." % submission_id)
                submission["failed"] = True
                submission["error"] = "timed out"
            else:
                siemplify.LOGGER.info("Submission %s is running." % submission_id)
                still_running = True
        except Exception as err:
            siemplify.LOGGER.exception("Couldn't check the status of submission: %s" % submission_id)
            submission["failed"] = True
            submission["error"] = str(err)

    result_data["is_finished"] = not still_running

    finished = [item for item in submissions if item.get("is_finished")]
    failed = [item for item in submissions if item.get("failed")]

    if still_running:
        output_message = "%d/%d submission(s) finished." % (len(finished), len(submissions))
        result_value = json.dumps(result_data)
        status = EXECUTION_STATE_INPROGRESS
        siemplify.result.add_result_json(result_value)
    else:
        malicious = [item for item in finished if item.get("verdict") == "malicious"]
        output_message = "%d/%d submission(s) finished (%d malicious, %d failed)." % (
            len(finished),
            len(submissions),
            len(malicious),
            len(failed),
        )
        if failed:
            output_message += " Failed: " + "; ".join(
                "%s (%s)" % (item["source"], item.get("error", "unknown error")) for item in failed
            )
        if create_insight:
            for item in create_submission_insights(siemplify, vmray, submissions):
                output_message += " WARNING: Failed to create the case insight for %s." % item
        result_value = True
        status = EXECUTION_STATE_COMPLETED
        siemplify.result.add_result_json(result_data)

    return result_value, status, output_message


@output_handler
def main(is_first_run):
    siemplify = SiemplifyAction()
    siemplify.script_name = SUBMIT_SAMPLE_SCRIPT_NAME

    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # debug: current working directory of the action process, to help diagnose
    # relative-path/FILE_PATH issues and where the server actually executes this script from
    siemplify.LOGGER.info("Current working directory (os.getcwd()): %s" % os.getcwd())

    # initializing integration parameters for Submit Sample Action
    api_key = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
    )
    url = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
    )
    ssl_verify = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Verify SSL", input_type=bool, is_mandatory=True, print_value=True
    )

    # initializing action specific parameters for Submit Sample Action
    sample_file_path = siemplify.extract_action_param(
        param_name="File Path", input_type=str, is_mandatory=False, print_value=True
    )
    file_names = siemplify.extract_action_param(
        param_name="File Names", input_type=str, is_mandatory=False, print_value=True
    )
    archive_password = siemplify.extract_action_param(
        param_name="Archive Password", input_type=str, is_mandatory=False, print_value=False
    )
    submission_comment = siemplify.extract_action_param(
        param_name="Submission Comment", input_type=str, is_mandatory=False, print_value=True
    )
    tags = siemplify.extract_action_param(param_name="Tags", input_type=str, is_mandatory=False, print_value=True)
    analysis_timeout = siemplify.extract_action_param(
        param_name="Analysis Timeout", input_type=str, is_mandatory=False, print_value=True
    )
    analyzer_mode = siemplify.extract_action_param(
        param_name="Analyzer Mode", input_type=str, is_mandatory=False, print_value=True
    )

    create_insight = siemplify.extract_action_param(
        param_name="Create Insight", input_type=bool, default_value=True, is_mandatory=False, print_value=True
    )

    VMRayConfig.API_KEY = api_key
    VMRayConfig.URL = url
    VMRayConfig.SSL_VERIFY = ssl_verify

    # check and initialize given parameters to config
    if submission_comment is not None and len(submission_comment) > 0:
        VMRayConfig.SUBMISSION_COMMENT = submission_comment

    if tags is not None and len(csv_to_list(tags)) > 0:
        VMRayConfig.SUBMISSION_TAGS = csv_to_list(tags)

    try:
        validated_timeout = validate_integer_param(analysis_timeout, "Analysis Timeout", allow_none=True, min_value=1)
        if validated_timeout is not None:
            VMRayConfig.ANALYSIS_TIMEOUT = validated_timeout

        if analyzer_mode and analyzer_mode.strip():
            if analyzer_mode.strip() not in SUPPORTED_ANALYZER_MODES:
                raise InvalidAnalyzerModeException(
                    "Invalid value for 'Analyzer Mode'. Supported values are: %s" % ", ".join(SUPPORTED_ANALYZER_MODES)
                )
            VMRayConfig.ANALYZER_MODE = analyzer_mode.strip()
    except (InvalidIntegerException, InvalidAnalyzerModeException) as err:
        siemplify.LOGGER.error(str(err))
        siemplify.end(str(err), False, EXECUTION_STATE_FAILED)
        return

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    # set default values to status variables
    output_message = ""
    result_value = False
    status = EXECUTION_STATE_INPROGRESS

    # Initializing VMRay API Instance
    vmray = VMRay(siemplify.LOGGER, VMRayConfig)

    try:
        # Authenticating VMRay API
        vmray.authenticate()

        # Doing healtcheck for VMRay API endpoint
        vmray.healthcheck()

        if is_first_run:
            # If it is the first run of the action, we need to resolve which file(s) to submit.
            if sample_file_path:
                # Manual File Path override - behaves like before, ignores case attachments.
                sample_files = [(sample_file_path, os.path.basename(sample_file_path))]
            else:
                # No manual path given - pull the file(s) from the case attachments instead.
                sample_files = get_case_sample_files(siemplify, [name.lower() for name in csv_to_list(file_names)])

            if not sample_files:
                output_message = "No matching attachments found on case %s." % siemplify.case_id
                result_value = False
                status = EXECUTION_STATE_FAILED
            else:
                result_value, status, output_message = start_operation(
                    siemplify, vmray, sample_files, archive_password, create_insight
                )

        if status == EXECUTION_STATE_INPROGRESS:
            # If the action has started and is still running, the sample(s) have already been sent

            # so we need to retrieve result from the iteration before with using additional_data parameter
            result_data = (
                result_value
                if result_value
                else siemplify.extract_action_param(param_name="additional_data", default_value="{}")
            )

            # query status of submission(s)
            result_value, status, output_message = query_operation_status(
                siemplify, vmray, json.loads(result_data), create_insight
            )

    except Exception as err:
        # we got an exception when doing API requests
        siemplify.LOGGER.exception(err)

        # set necessary variables with error codes and messages
        output_message = "Error executing action %s. Reason: %s" % (SUBMIT_SAMPLE_SCRIPT_NAME, str(err))
        result_value = False
        status = EXECUTION_STATE_FAILED

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")

    siemplify.LOGGER.info(
        "\n  status: %s\n  result_value: %s\n  output_message: %s" % (status, result_value, output_message)
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    is_first_run = len(sys.argv) < 3 or sys.argv[2].lower() == "true"
    main(is_first_run)
