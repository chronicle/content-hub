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
import json
import shutil
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, TypeAlias

from soar_sdk.SiemplifyDataModel import InsightType
from TIPCommon.base.action import Action, ExecutionState

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import (
    ANALYZER_MODE,
    COMMON_ACTION_ERROR_MESSAGE,
    INTEGRATION_NAME,
    SUBMIT_SAMPLE_SCRIPT_NAME,
    VMRayConfig,
)
from ..core.utils_manager import csv_to_list, validate_optional_integer_param
from ..core.vmray_api_manager import VMRay
from ..core.vmray_exceptions import InvalidAnalyzerModeException, InvalidIntegerException

if TYPE_CHECKING:
    from soar_sdk.SiemplifyAction import SiemplifyAction
    from TIPCommon.types import Entity, SingleJson

SUPPORTED_ANALYZER_MODES: tuple[str, ...] = (
    ANALYZER_MODE.REPUTATION,
    ANALYZER_MODE.REPUTATION_STATIC,
    ANALYZER_MODE.REPUTATION_STATIC_DYNAMIC,
    ANALYZER_MODE.STATIC_DYNAMIC,
    ANALYZER_MODE.STATIC,
)

# Extra buffer (seconds) added on top of the VMRay analysis timeout before this
# action gives up polling a submission and reports it as timed out.
POLL_TIMEOUT_BUFFER_SECONDS: int = 60
ATTACHMENTS_REQUEST_TIMEOUT_SECONDS: int = 30

# Wall-item "type" value of a file attachment in the case-wall metadata.
FILE_ATTACHMENT_TYPE: int = 4

# (result_value, execution_state, output_message) of one phase of the action.
_Outcome: TypeAlias = tuple[bool | str, ExecutionState, str]


class _SampleFile(NamedTuple):
    """A file to submit: where it is, the name to show, and whether the action created it."""

    path: str
    display_name: str
    is_temp: bool


def _extract_attachments_list(raw_attachments: object) -> list[SingleJson]:
    """Normalize the (undocumented) shape of ``SiemplifyAction.get_attachments()``.

    "caseComments"/"wall_data" are the top-level keys the platform's own case-wall
    endpoint actually returns under (confirmed against Google's
    ``TIPCommon.rest.soar_api.get_attachments_metadata``, which the SDK's "Get Attachment"
    FileUtilities action uses); the rest are kept as a fallback for differently-shaped
    responses.

    Args:
        raw_attachments: Whatever ``siemplify.get_attachments()`` returned.

    Returns:
        The attachment metadata dicts.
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


def _get_attachment_id(attachment: SingleJson) -> str | int | None:
    """Best-effort lookup of the attachment identifier used by ``get_attachment()``.

    "evidenceId" is the authoritative field - it's what the platform's own attachment
    helpers pass to ``siemplify.get_attachment()`` - so it's checked first, including its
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


def _get_attachment_filename(attachment: SingleJson) -> str:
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


def _is_file_attachment(attachment: SingleJson) -> bool:
    """Tell file attachments apart from other case wall items (comments, insights, etc.).

    Type 4 is a file attachment; if "type" isn't present at all, the item is assumed to
    already be an attachment.
    """
    item_type = attachment.get("type")
    return item_type is None or item_type == FILE_ATTACHMENT_TYPE


def _get_case_attachments_metadata(siemplify: SiemplifyAction, case_id: str) -> SingleJson | list[SingleJson]:
    """List the case's case-wall attachments.

    ``siemplify.get_attachments()`` only ever calls the legacy "Attachments?caseId={}" SDK
    endpoint. On a "one platform" (1P/Chronicle-native) backed SecOps tenant that legacy
    listing endpoint doesn't return usable data - unlike ``siemplify.get_attachment()`` (the
    per-file content download), it was never updated to route through the 1P compatibility
    shim. This is why FileUtilities' "Get Attachment" action keeps working on such tenants
    (it goes through Google's TIPCommon, which detects the 1P tenant and calls the native
    "caseComments" resource instead - see TIPCommon.rest.soar_platform_clients
    .one_platform_soar_api.OnePlatformSoarApi.get_attachments_metadata()) while plain
    ``siemplify.get_attachments()`` silently comes back empty here. Replicate that same
    native call - using only attributes SiemplifyAction already exposes, no TIPCommon
    dependency needed - and fall back to the legacy call on non-1P tenants.

    Args:
        siemplify: The SOAR action object.
        case_id: The case identifier.

    Returns:
        Whatever the platform's attachments-listing endpoint returned (parsed JSON).
    """
    if not getattr(siemplify, "_one_platform_support", False):
        return siemplify.get_attachments(case_id)

    api_root = siemplify.sdk_config.one_platform_api_root_uri_format.format("v1alpha")
    url = f"{api_root}/cases/{case_id}/caseComments"
    params = {
        "$expand": "caseAttachment",
        "$filter": ("caseAttachment/fileName ne null and caseAttachment/fileType ne null and isDeleted eq false"),
    }

    siemplify.LOGGER.info(f"Calling native 1P attachments endpoint: GET {url}")
    response = siemplify.session.get(url, params=params, timeout=ATTACHMENTS_REQUEST_TIMEOUT_SECONDS)
    response.raise_for_status()
    return response.json()


def _filter_by_name(attachments: list[SingleJson], name_filters: list[str]) -> list[SingleJson]:
    """Keep the attachments whose file name contains one of the lowercase filters."""
    return [
        attachment
        for attachment in attachments
        if any(name_filter in _get_attachment_filename(attachment).lower() for name_filter in name_filters)
    ]


def _failed_suffix(failed: list[SingleJson]) -> str:
    """Build the " Failed: ..." message tail listing every failed submission and its reason."""
    return " Failed: " + "; ".join(f"{item['source']} ({item.get('error', 'unknown error')})" for item in failed)


def _sample_failure_reason(submission: SingleJson) -> str | None:
    """Return the failure reason shown in the insight of a failed submission."""
    reason = submission.get("error")
    if submission.get("submission_id") is None:
        # The sample never became a VMRay submission, so nothing was analysed.
        return (
            f"{str(reason or 'Unknown error').rstrip('.')}. No submission was created in VMRay, "
            "so nothing was analysed and no analysis quota was used."
        )
    return reason


def prepare_sample_insight(submission: SingleJson, sample: SingleJson | None = None) -> str:
    """Build the Case Wall insight for one submitted sample file.

    Shows the verdict and score, the sample's type / created time / hashes and a link to
    VMRay, or - when the submission failed - an alert block carrying VMRay's real failure
    reason (e.g. "Incorrect archive password").

    Args:
        submission: The submission dict tracked while the action runs.
        sample: Optional dict from ``insight.sample_facts()``; empty when the lookup failed.

    Returns:
        The HTML content of the insight.
    """
    sample = sample or {}
    ids = [("Submission ID", submission.get("submission_id")), ("Sample ID", submission.get("sample_id"))]

    if submission.get("failed"):
        return _failed_sample_insight(submission, ids)

    verdict = str(submission.get("verdict") or "unknown").lower()
    severity = submission.get("severity")
    return insight.card(
        insight.title("VMRay Sample Submission", submission.get("source")),
        insight.hero(
            verdict,
            submission.get("score"),
            insight.HeroOptions(
                score_label="Score",
                badges=[(f"Severity: {severity}", insight.verdict_color(severity))] if severity else None,
            ),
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


def _failed_sample_insight(submission: SingleJson, ids: list[tuple[str, object]]) -> str:
    """Build the alert-style insight of a failed sample submission."""
    return insight.card(
        insight.title("VMRay Sample Submission", submission.get("source")),
        insight.hero("failed", options=insight.HeroOptions(verdict_label="Submission Status")),
        insight.error_banner("Sample could not be submitted or analysed", _sample_failure_reason(submission)),
        insight.tiles(ids),
    )


def _poll_deadline(result_data: SingleJson) -> float | None:
    """Return the epoch time after which unfinished submissions are reported as timed out."""
    # Blobs written before the deadline was introduced carry no start time: no deadline then.
    started_at = result_data.get("started_at")
    analysis_timeout = result_data.get("analysis_timeout")
    if started_at is None or analysis_timeout is None:
        return None
    return started_at + analysis_timeout + POLL_TIMEOUT_BUFFER_SECONDS


def _record_finished(submission: SingleJson, result: SingleJson) -> None:
    """Copy the verdict details of a finished VMRay submission onto the tracked submission."""
    submission["is_finished"] = True
    submission["verdict"] = result["submission_verdict"]
    # Extra fields (additive) used by the Case Wall insight and available to later playbook steps.
    submission["severity"] = result.get("submission_severity")
    submission["score"] = result.get("submission_score")
    submission["webif_url"] = result.get("submission_webif_url")
    submission["sample_sha256"] = result.get("submission_sample_sha256")


def _mark_failed(submission: SingleJson, error: str) -> None:
    """Flag the tracked submission as failed with the given reason."""
    submission["failed"] = True
    submission["error"] = error


class SubmitSample(Action):
    """Submit case attachments (or a file path) to VMRay and poll until the analysis ends."""

    def __init__(self) -> None:
        super().__init__(SUBMIT_SAMPLE_SCRIPT_NAME)
        self.sample_file_path: str | None = None
        self.file_names: str | None = None
        self.archive_password: str | None = None
        self.submission_comment: str | None = None
        self.tags: str | None = None
        self.analysis_timeout: str | None = None
        self.analyzer_mode: str | None = None
        self.create_insight: bool = True

    # ---------------------------------------------------------------- parameters

    def _extract_action_parameters(self) -> None:
        """Read the integration and action parameters into the action and VMRayConfig."""
        # debug: current working directory of the action process, to help diagnose
        # relative-path/FILE_PATH issues and where the server actually executes this script from
        self.soar_action.LOGGER.info(f"Current working directory (os.getcwd()): {Path.cwd()}")

        self._extract_integration_parameters()
        self._extract_submission_parameters()
        self._apply_submission_options()

    def _extract_integration_parameters(self) -> None:
        """Read the integration parameters into the shared VMRay configuration."""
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

    def _extract_submission_parameters(self) -> None:
        """Read the action parameters of the Submit Sample action."""
        soar = self.soar_action
        self.sample_file_path = soar.extract_action_param(
            param_name="File Path", input_type=str, is_mandatory=False, print_value=True
        )
        self.file_names = soar.extract_action_param(
            param_name="File Names", input_type=str, is_mandatory=False, print_value=True
        )
        self.archive_password = soar.extract_action_param(
            param_name="Archive Password", input_type=str, is_mandatory=False, print_value=False
        )
        self.submission_comment = soar.extract_action_param(
            param_name="Submission Comment", input_type=str, is_mandatory=False, print_value=True
        )
        self.tags = soar.extract_action_param(param_name="Tags", input_type=str, is_mandatory=False, print_value=True)
        self.analysis_timeout = soar.extract_action_param(
            param_name="Analysis Timeout", input_type=str, is_mandatory=False, print_value=True
        )
        self.analyzer_mode = soar.extract_action_param(
            param_name="Analyzer Mode", input_type=str, is_mandatory=False, print_value=True
        )
        self.create_insight = soar.extract_action_param(
            param_name="Create Insight", input_type=bool, default_value=True, is_mandatory=False, print_value=True
        )

    def _apply_submission_options(self) -> None:
        """Store the optional comment and tags in the VMRay configuration."""
        if self.submission_comment is not None and len(self.submission_comment) > 0:
            VMRayConfig.SUBMISSION_COMMENT = self.submission_comment

        if self.tags is not None and len(csv_to_list(self.tags)) > 0:
            VMRayConfig.SUBMISSION_TAGS = csv_to_list(self.tags)

    def _apply_validated_options(self) -> None:
        """Validate the analysis timeout and analyzer mode and store them in the VMRay configuration.

        Raises:
            InvalidIntegerException: If the Analysis Timeout is not a positive integer.
            InvalidAnalyzerModeException: If the Analyzer Mode is not supported.
        """
        validated_timeout = validate_optional_integer_param(self.analysis_timeout, "Analysis Timeout", min_value=1)
        if validated_timeout is not None:
            VMRayConfig.ANALYSIS_TIMEOUT = validated_timeout

        if self.analyzer_mode and self.analyzer_mode.strip():
            if self.analyzer_mode.strip() not in SUPPORTED_ANALYZER_MODES:
                msg = f"Invalid value for 'Analyzer Mode'. Supported values are: {', '.join(SUPPORTED_ANALYZER_MODES)}"
                raise InvalidAnalyzerModeException(msg)
            VMRayConfig.ANALYZER_MODE = self.analyzer_mode.strip()

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    # -------------------------------------------------------------------- flow

    def _set_outcome(self, outcome: _Outcome) -> None:
        """Store the result value, execution state and output message of the action."""
        result_value, self.execution_state, self.output_message = outcome
        # The public ``result_value`` setter only accepts bool, but the in-progress result value is the
        # JSON string carrying the state that the next run reads back, so it is set directly.
        self._result_value = result_value

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Validate the options, then submit the samples and/or poll their analysis."""
        try:
            self._apply_validated_options()
        except (InvalidIntegerException, InvalidAnalyzerModeException) as err:
            self.soar_action.LOGGER.error(str(err))
            self._set_outcome((False, ExecutionState.FAILED, str(err)))
            return

        try:
            # Authenticating VMRay API
            self.api_client.authenticate()

            # Doing healtcheck for VMRay API endpoint
            self.api_client.healthcheck()

            self._set_outcome(self._submit_and_poll())
        except Exception as err:
            # we got an exception when doing API requests
            self.soar_action.LOGGER.exception(err)
            message = COMMON_ACTION_ERROR_MESSAGE % (SUBMIT_SAMPLE_SCRIPT_NAME, err)
            self._set_outcome((False, ExecutionState.FAILED, message))

    def _submit_and_poll(self) -> _Outcome:
        """Run the submit phase on the first run, then poll the tracked submissions if still running."""
        outcome: _Outcome = (False, ExecutionState.IN_PROGRESS, "")

        if self.is_first_run:
            outcome = self._first_run()

        result_value, status, _message = outcome
        if status == ExecutionState.IN_PROGRESS:
            # If the action has started and is still running, the sample(s) have already been sent
            # so we need to retrieve result from the iteration before with using additional_data
            # parameter. It is intentionally not declared in the action's YAML: the platform
            # injects it on every re-run with the result value of the previous iteration.
            result_data = (
                result_value
                if result_value
                else self.soar_action.extract_action_param(param_name="additional_data", default_value="{}")
            )

            # query status of submission(s)
            outcome = self._query_operation_status(json.loads(result_data))

        return outcome

    def _first_run(self) -> _Outcome:
        """Resolve the file(s) to submit and send them to VMRay."""
        if self.sample_file_path:
            # Manual File Path override - behaves like before, ignores case attachments.
            sample_files = [_SampleFile(self.sample_file_path, Path(self.sample_file_path).name, is_temp=False)]
        else:
            # No manual path given - pull the file(s) from the case attachments instead.
            sample_files = self._get_case_sample_files([name.lower() for name in csv_to_list(self.file_names)])

        if not sample_files:
            message = f"No matching attachments found on case {self.soar_action.case_id}."
            return False, ExecutionState.FAILED, message

        return self._start_operation(sample_files)

    # ------------------------------------------------------------- attachments

    def _get_case_sample_files(self, name_filters: list[str]) -> list[_SampleFile]:
        """Fetch the current case's attachments and download the matching ones to temp files.

        Args:
            name_filters: Lowercase name/extension substrings to filter on (empty = no filter).

        Returns:
            (local_file_path, display_name) tuples for the matching attachments.

        Raises:
            Exception: When attachment metadata cannot be retrieved from Siemplify.
        """
        soar = self.soar_action
        soar.LOGGER.info(f"Fetching attachments for case {soar.case_id}")

        raw_attachments = _get_case_attachments_metadata(soar, soar.case_id)

        # The raw response can contain case data (file names, paths, authors), so it is only
        # logged at DEBUG level; INFO carries just the response type and the item counts.
        soar.LOGGER.debug(
            f"Raw get_attachments() response (type={type(raw_attachments).__name__}): "
            f"{json.dumps(raw_attachments)[:4000]}"
        )

        extracted = _extract_attachments_list(raw_attachments)
        soar.LOGGER.info(f"_extract_attachments_list() found {len(extracted)} raw item(s).")

        attachments = [attachment for attachment in extracted if _is_file_attachment(attachment)]
        soar.LOGGER.info(f"Case {soar.case_id} has {len(attachments)} attachment(s).")

        if name_filters:
            attachments = _filter_by_name(attachments, name_filters)
            soar.LOGGER.info(f"{len(attachments)} attachment(s) matched File Names filter {name_filters}")

        return self._download_attachments(attachments)

    def _download_attachments(self, attachments: list[SingleJson]) -> list[_SampleFile]:
        """Download each attachment to a local temp file so it can be submitted to VMRay."""
        sample_files: list[_SampleFile] = []
        tmp_dir = Path(tempfile.mkdtemp(prefix="vmray_submit_sample_"))

        try:
            for index, attachment in enumerate(attachments):
                self._download_attachment(attachment, index, tmp_dir, sample_files)
        except Exception:
            # Don't leave the temp directory and the files downloaded so far behind.
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise

        if not sample_files:
            # Nothing was downloaded: don't leave the empty temp dir behind.
            shutil.rmtree(tmp_dir, ignore_errors=True)
        return sample_files

    def _download_attachment(
        self, attachment: SingleJson, index: int, tmp_dir: Path, sample_files: list[_SampleFile]
    ) -> None:
        """Download one attachment into its own sub-directory of tmp_dir and record it in sample_files."""
        attachment_id = _get_attachment_id(attachment)
        display_name = _get_attachment_filename(attachment)

        if attachment_id is None:
            self.soar_action.LOGGER.error(
                f"Skipping attachment '{display_name}' - couldn't determine its attachment id."
            )
            return

        try:
            content = self.soar_action.get_attachment(attachment_id)
        except Exception as err:
            # A single broken/corrupted attachment on the case (e.g. a backend 500 from
            # legacyAttachmentData) shouldn't abort the whole action - skip it and keep
            # going with the rest.
            self.soar_action.LOGGER.exception(
                f"Skipping attachment '{display_name}' (id={attachment_id}) - failed to download it: {err}"
            )
            return

        # The name comes from untrusted case metadata: keep only its last path component and refuse the ones that
        # resolve to a directory. Each attachment gets its own sub-directory named after its position (not its id,
        # which is also untrusted and may repeat), so same-named attachments can't overwrite each other and VMRay
        # still receives the original file name.
        raw_name = Path(display_name).name
        safe_name = f"attachment_{index}" if raw_name in ("", ".", "..") else raw_name
        attachment_dir = tmp_dir / str(index)
        attachment_dir.mkdir()
        local_file_path = attachment_dir / safe_name
        local_file_path.write_bytes(content.getvalue())
        sample_files.append(_SampleFile(str(local_file_path), display_name, is_temp=True))

    # ----------------------------------------------------------------- insights

    def _create_submission_insights(self, submissions: list[SingleJson]) -> list[str]:
        """Create one Case Wall insight per submission (finished or failed).

        For finished submissions the sample is looked up once for its type, created time and
        hashes; if that lookup fails the insight is still created with what we already have.

        Returns:
            "<file> (error: ...)" strings for the insights that could not be created.
        """
        failures: list[str] = []
        for submission in submissions:
            sample = self._lookup_sample_facts(submission)
            try:
                self.soar_action.create_case_insight(
                    triggered_by=INTEGRATION_NAME,
                    title=f"VMRay Sample Submission - {submission.get('source')}",
                    content=prepare_sample_insight(submission, sample),
                    entity_identifier="",
                    severity=insight.insight_severity(
                        "failed" if submission.get("failed") else submission.get("verdict")
                    ),
                    insight_type=InsightType.General,
                )
            except Exception as err:
                failures.append(f"{submission.get('source')} (error: {err})")
                self.soar_action.LOGGER.error(f"Failed to create insight for {submission.get('source')}: {err}")
        return failures

    def _lookup_sample_facts(self, submission: SingleJson) -> SingleJson:
        """Look up the sample of a finished submission; empty when it failed or the lookup fails."""
        if submission.get("failed") or submission.get("sample_id") is None:
            return {}
        try:
            return insight.sample_facts(self.api_client.get_sample(submission["sample_id"], sample_id=True))
        except Exception as err:
            self.soar_action.LOGGER.error(f"Sample lookup for {submission.get('sample_id')} failed: {err}")
            return {}

    def _insight_warnings(self, submissions: list[SingleJson]) -> str:
        """Create the insights and return the warning text for the ones that could not be created."""
        return "".join(
            f" WARNING: Failed to create the case insight for {item}."
            for item in self._create_submission_insights(submissions)
        )

    # -------------------------------------------------------------- start phase

    def _submit_one(self, sample_file: _SampleFile) -> SingleJson:
        """Submit one sample file to VMRay and return its tracked submission dict."""
        local_file_path, display_name = sample_file.path, sample_file.display_name
        try:
            # submit sample with file path and archive password parameters.
            # submit_sample() always returns a dict: either the submission info,
            # or {"error": "<actual VMRay failure reason>"} (e.g. "Incorrect
            # archive password") so that reason can be surfaced to the analyst
            # instead of a generic failure message.
            submission = self.api_client.submit_sample(local_file_path, self.archive_password)

            if submission.get("submission_id") is not None:
                return {
                    "source": display_name,
                    "submission_id": submission["submission_id"],
                    "sample_id": submission["sample_id"],
                    "is_finished": False,
                }

            error_message = submission.get("error", "Couldn't retrieve submission results.")
            self.soar_action.LOGGER.error(f"Couldn't submit the file: {display_name}. Reason: {error_message}")
            return {"source": display_name, "failed": True, "error": error_message}
        except Exception as err:
            self.soar_action.LOGGER.exception(f"Couldn't submit the file: {display_name}")
            return {"source": display_name, "failed": True, "error": str(err)}
        finally:
            # Only delete files this action downloaded. A File Path given by the analyst is theirs.
            if sample_file.is_temp:
                self._remove_temp_file(local_file_path)

    @staticmethod
    def _remove_temp_file(local_file_path: str) -> None:
        """Delete a downloaded temp file, its per-attachment directory and the temp root once each is empty."""
        path = Path(local_file_path)
        with contextlib.suppress(OSError):
            path.unlink()
        for directory in (path.parent, path.parent.parent):
            try:
                # Fails (and is ignored) while other attachments are still in the directory.
                directory.rmdir()
            except OSError:
                break

    def _start_operation(self, sample_files: list[_SampleFile]) -> _Outcome:
        """Submit the given sample file(s) to VMRay and build the outcome of the start phase."""
        self.soar_action.LOGGER.info("start_operation function is invoked")

        submissions = [self._submit_one(sample_file) for sample_file in sample_files]

        succeeded = [item for item in submissions if not item.get("failed")]
        failed = [item for item in submissions if item.get("failed")]

        if succeeded:
            result_value: bool | str = json.dumps({
                "is_finished": False,
                "submissions": submissions,
                "started_at": time.time(),
                "analysis_timeout": VMRayConfig.ANALYSIS_TIMEOUT,
            })
            output_message = f"{len(succeeded)}/{len(submissions)} file(s) submitted successfully."
            status = ExecutionState.IN_PROGRESS
        else:
            result_value = False
            output_message = f"File submission failed for all {len(submissions)} file(s)."
            status = ExecutionState.FAILED
            if self.create_insight:
                output_message += self._insight_warnings(submissions)

        if failed:
            output_message += _failed_suffix(failed)

        return result_value, status, output_message

    # --------------------------------------------------------------- poll phase

    def _check_submission(self, submission: SingleJson, poll_deadline: float | None) -> bool:
        """Refresh one tracked submission from VMRay.

        Returns:
            True when the submission is still running.
        """
        submission_id = submission["submission_id"]
        logger = self.soar_action.LOGGER

        try:
            status, result = self.api_client.is_submission_finished(submission_id)

            if status is None:
                logger.error(f"Status check failed for submission {submission_id}.")
                _mark_failed(submission, f"Status check failed for submission {submission_id}.")
            elif status:
                logger.info(f"Submission {submission_id} finished.")
                _record_finished(submission, result)
            elif poll_deadline is not None and time.time() > poll_deadline:
                logger.error(f"Submission {submission_id} timed out.")
                _mark_failed(submission, "timed out")
            else:
                logger.info(f"Submission {submission_id} is running.")
                return True
        except Exception as err:
            logger.exception(f"Couldn't check the status of submission: {submission_id}")
            _mark_failed(submission, str(err))
        return False

    def _query_operation_status(self, result_data: SingleJson) -> _Outcome:
        """Query the result of every submission tracked in result_data and build the outcome."""
        self.soar_action.LOGGER.info("query_operation_status function is invoked")

        submissions = result_data["submissions"]
        poll_deadline = _poll_deadline(result_data)
        still_running = False

        for submission in submissions:
            if submission.get("failed") or submission.get("is_finished"):
                continue
            if self._check_submission(submission, poll_deadline):
                still_running = True

        result_data["is_finished"] = not still_running

        if still_running:
            finished = [item for item in submissions if item.get("is_finished")]
            result_value = json.dumps(result_data)
            self.soar_action.result.add_result_json(result_value)
            message = f"{len(finished)}/{len(submissions)} submission(s) finished."
            return result_value, ExecutionState.IN_PROGRESS, message

        message = self._finished_message(submissions)
        self.soar_action.result.add_result_json(result_data)
        has_finished = any(item.get("is_finished") for item in submissions)
        return has_finished, ExecutionState.COMPLETED, message

    def _finished_message(self, submissions: list[SingleJson]) -> str:
        """Build the output message once no submission is running any more (creating the insights)."""
        finished = [item for item in submissions if item.get("is_finished")]
        failed = [item for item in submissions if item.get("failed")]
        malicious = [item for item in finished if item.get("verdict") == "malicious"]
        message = (
            f"{len(finished)}/{len(submissions)} submission(s) finished "
            f"({len(malicious)} malicious, {len(failed)} failed)."
        )
        if failed:
            message += _failed_suffix(failed)
        if self.create_insight:
            message += self._insight_warnings(submissions)
        return message


def main() -> None:
    """Run the Submit Sample action."""
    SubmitSample().run()


if __name__ == "__main__":
    main()
