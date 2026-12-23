# Copyright 2026 Google LLC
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

import dataclasses
import json
import os
import pathlib
import sys
import uuid
import zipfile
from functools import partial
from typing import TYPE_CHECKING, Any

from soar_sdk.ScriptResult import (
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_FAILED,
    EXECUTION_STATE_INPROGRESS,
)
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import EntityTypes
from soar_sdk.SiemplifyUtils import output_handler
from TIPCommon import (
    extract_action_param,
    extract_configuration_param,
)

from ..core.FireEyeHXManager import (
    FireEyeHXManager,
    FireEyeHXManagerError,
    FireEyeHXNotFoundError,
)
from ..core.UtilsManager import (
    EndpointFailureTracker,
    ErrorType,
    SummaryCounts,
    SummaryRunContext,
    classify_exception,
    get_agent_lookup_failure_counts,
    get_target_scope_counts,
    log_action_result_summary,
    log_target_setup_error_summary,
    log_timeout_marker_once,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

INTEGRATION_NAME = "FireEyeHX"
SCRIPT_NAME = "Get File"
SUPPORTED_ENTITIES = [EntityTypes.HOSTNAME, EntityTypes.ADDRESS]
MAX_FILE_SIZE_MB = 100
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024
ACQUISITION_MODULES: tuple[str, ...] = (
    "file-acquisition-api",
    "file-acquisition-raw",
    "w32apifile-acquisition",
    "w32rawfile-acquisition",
)
ACQUISITION_FAILED_STATE_ERROR_TYPES: Mapping[str, ErrorType] = {
    "FAILED": ErrorType.VENDOR_ERROR,
    "EXPIRED": ErrorType.TIMEOUT,
    "DELETED": ErrorType.CANCELLED,
    "CANCELLED": ErrorType.CANCELLED,
}


@dataclasses.dataclass(slots=True)
class AcquisitionParams:
    """Action parameters of the first run.

    Attributes:
        agent_id: Explicit Agent Id parameter, if provided.
        file_path: Full file path on the endpoint to acquire.
        use_api_mode: Whether to acquire the file using API mode.
        external_id: Optional external correlation identifier.
        skipped: The number of unsupported entities skipped.
    """

    agent_id: str | None
    file_path: str
    use_api_mode: bool
    external_id: str | None
    skipped: int = 0


def extract_zip_metadata(temp_filename, zip_passphrase=None, siemplify=None):
    """Safely extract manifest.json metadata from zip package."""
    zip_metadata = {}
    if pathlib.Path(temp_filename).exists():
        try:
            with zipfile.ZipFile(temp_filename) as zf:
                if zip_passphrase:
                    zf.setpassword(zip_passphrase.encode("utf-8"))
                for filename in zf.namelist():
                    if "manifest.json" in filename:
                        try:
                            zip_metadata = json.loads(zf.read(filename).decode("utf-8"))
                            break
                        except Exception as manifest_err:
                            if siemplify:
                                siemplify.LOGGER.exception(f"Error reading manifest: {manifest_err}")
        except Exception as e:
            if siemplify:
                siemplify.LOGGER.exception(f"Error extracting zip metadata: {e}")
    return zip_metadata


def split_file_path(file_path):
    """Split a file path into directory and file name, supporting Windows and Unix paths."""
    file_dir, file_name = "", file_path
    if "\\" in file_path:
        file_dir, file_name = file_path.rsplit("\\", 1)
    elif "/" in file_path:
        file_dir, file_name = file_path.rsplit("/", 1)
    return file_name, file_dir


def has_acquired_file(manifest: object) -> bool | None:
    """Check if the manifest of an acquisition package lists an acquired file.

    Args:
        manifest: The manifest.json content of the acquisition package.

    Returns:
        True or False, or None if the manifest is missing or has no list of audits. Never raises.
    """
    audits = manifest.get("audits") if isinstance(manifest, dict) else None
    if not isinstance(audits, list):
        return None

    return any(
        isinstance(result, dict) and result.get("payload") and result.get("type") == "application/octet-stream"
        for audit in audits
        if isinstance(audit, dict) and audit.get("generator") in ACQUISITION_MODULES
        for result in (audit.get("results") if isinstance(audit.get("results"), list) else [])
    )


def get_single_target_counts(
    failure: str | Exception | None = None,
    skipped: int = 0,
    endpoint_failures: EndpointFailureTracker | None = None,
    target_key: object = "target",
) -> SummaryCounts:
    """Count the one target of the action for the summary line.

    Args:
        failure: The error type or the exception of the target, or None if it succeeded.
        skipped: The number of unsupported entities skipped.
        endpoint_failures: Optional in-memory tracker to record a caught endpoint exception.
        target_key: Key identifying the target in endpoint_failures.

    Returns:
        The target counts of the run.
    """
    if failure is None:
        if endpoint_failures is not None:
            endpoint_failures.discard(target_key)
        return SummaryCounts(targets=1, succeeded=1, skipped=skipped)
    if isinstance(failure, Exception):
        error_type = classify_exception(failure)[0]
        if endpoint_failures is not None:
            endpoint_failures.record(target_key, error_type, failure)
    else:
        error_type = failure
        if endpoint_failures is not None:
            endpoint_failures.discard(target_key)

    return SummaryCounts(targets=1, succeeded=0, error_types=[error_type], skipped=skipped)


def start_file_acquisition(
    siemplify: SiemplifyAction,
    hx_manager: FireEyeHXManager,
    params: AcquisitionParams,
    endpoint_failures: EndpointFailureTracker | None = None,
) -> tuple[str, str, int, Callable[[], SummaryCounts]]:
    """Start the file acquisition process.

    Args:
        siemplify: The action object.
        hx_manager: The FireEye HX manager.
        params: The action parameters of the first run.
        endpoint_failures: Optional in-memory list to record caught endpoint exceptions.

    Returns:
        The output message, result value, execution state, and summary count callable.
    """
    file_name, file_path = split_file_path(params.file_path)
    agent_id = hx_manager.resolve_agent_id_from_entities(
        target_entities=siemplify.target_entities,
        agent_id_param=params.agent_id,
    )
    if not agent_id:
        output_message = "No valid agent_id was supplied or found across target entities."
        siemplify.LOGGER.error(output_message)
        return (
            output_message,
            "false",
            EXECUTION_STATE_FAILED,
            lambda: get_agent_lookup_failure_counts(
                siemplify.target_entities,
                hx_manager.lookup_errors,
                params.skipped,
                endpoint_failures=endpoint_failures,
            ),
        )

    siemplify.LOGGER.info(f"Target Agent ID: {agent_id}")
    count_target = partial(
        get_single_target_counts,
        skipped=params.skipped,
        endpoint_failures=endpoint_failures,
        target_key=agent_id,
    )
    try:
        data = hx_manager.create_file_acquisition(
            agent_id=agent_id,
            file_path=file_path,
            file_name=file_name,
            external_id=params.external_id,
            use_api_mode=params.use_api_mode,
            comment="Acquiring file through Chronicle SOAR",
        )
    except (FireEyeHXNotFoundError, FireEyeHXManagerError) as mgr_err:
        siemplify.LOGGER.exception(str(mgr_err))
        return str(mgr_err), "false", EXECUTION_STATE_FAILED, partial(count_target, mgr_err)
    except Exception as e:
        siemplify.LOGGER.exception(f"Unexpected error creating file acquisition: {e}")
        return f"Unable to create file acquisition: {e}", "false", EXECUTION_STATE_FAILED, partial(count_target, e)

    acquisition_id = data.get("_id") or data.get("id") or data.get("acquisition_id")
    if not acquisition_id:
        output_message = f"Failed to acquire file: No acquisition ID in response data: {data}"
        siemplify.LOGGER.error(output_message)
        return output_message, "false", EXECUTION_STATE_FAILED, partial(count_target, ErrorType.VENDOR_ERROR)

    result_value = json.dumps({
        "acquisition_id": acquisition_id,
        "agent_id": agent_id,
        "file_name": file_name,
        "file_path": file_path,
        "skipped_count": params.skipped,
    })
    output_message = f"File acquisition {acquisition_id} requested for file '{file_name}' on agent {agent_id}."

    return output_message, result_value, EXECUTION_STATE_INPROGRESS, count_target


def poll_file_acquisition(
    siemplify: SiemplifyAction,
    hx_manager: FireEyeHXManager,
    acq_context: dict[str, Any],
    endpoint_failures: EndpointFailureTracker | None = None,
) -> tuple[str, str, int, Callable[[], SummaryCounts]]:
    """Poll the file acquisition status until complete or failed.

    Args:
        siemplify: The action object.
        hx_manager: The FireEye HX manager.
        acq_context: Deserialized async polling state.
        endpoint_failures: Optional in-memory list to record caught endpoint exceptions.

    Returns:
        The output message, result value, execution state, and summary count callable.
    """
    acquisition_id = acq_context.get("acquisition_id")
    agent_id = acq_context.get("agent_id")
    file_name = acq_context.get("file_name")
    count_target = partial(
        get_single_target_counts,
        skipped=acq_context.get("skipped_count", 0),
        endpoint_failures=endpoint_failures,
        target_key=agent_id or acquisition_id,
    )

    siemplify.LOGGER.info(f"Polling status for acquisition ID: {acquisition_id}")

    try:
        data = hx_manager.get_file_acquisition_by_id(acquisition_id)
    except Exception as e:
        output_message = f"Failed fetching status for acquisition {acquisition_id}: {e}"
        siemplify.LOGGER.exception(output_message)
        return output_message, "false", EXECUTION_STATE_FAILED, partial(count_target, e)

    current_state = data.get("state")
    siemplify.LOGGER.info(f"Acquisition state is: {current_state}")

    if current_state == "COMPLETE":
        zip_file_size = int(data.get("zip_file_size", 0) or 0)
        if zip_file_size > MAX_FILE_SIZE_BYTES:
            output_message = (
                f"The acquired zip size ({zip_file_size} bytes) exceeds the max allowed limit of {MAX_FILE_SIZE_MB}MB."
            )
            siemplify.LOGGER.error(output_message)
            try:
                hx_manager.delete_file_acquisition(acquisition_id)
            except Exception as del_err:
                siemplify.LOGGER.exception(f"Failed deleting oversized acquisition: {del_err}")
            return output_message, "false", EXECUTION_STATE_FAILED, partial(count_target, ErrorType.FILE_RESTRICTED)

        execution_folder = (
            getattr(siemplify, "run_folder", None) or getattr(siemplify, "execution_folder", None) or "/tmp"
        )
        temp_filename = os.path.join(execution_folder, f"{uuid.uuid4()}.zip")

        try:
            hx_manager.download_file_acquisition(acquisition_id, temp_filename)
            siemplify.LOGGER.info(f"Downloaded acquisition zip to: {temp_filename}")
        except Exception as dl_err:
            output_message = f"Failed to download acquisition zip for ID {acquisition_id}: {dl_err}"
            siemplify.LOGGER.exception(output_message)
            return output_message, "false", EXECUTION_STATE_FAILED, partial(count_target, dl_err)

        zip_passphrase = data.get("zip_passphrase")
        zip_metadata = extract_zip_metadata(temp_filename, zip_passphrase, siemplify)

        json_result = data.copy()
        if zip_metadata:
            json_result.update(zip_metadata)

        json_result["download_path"] = temp_filename
        file_acquired = has_acquired_file(zip_metadata)
        error_type = None if file_acquired else ErrorType.VENDOR_ERROR
        if file_acquired is not None:
            json_result["file_acquired"] = file_acquired
        if file_acquired is False:
            error_type = json_result["error_type"] = ErrorType.FILE_NOT_FOUND

        siemplify.result.add_result_json(json_result)
        output_message = f"File '{file_name}' was successfully acquired from host {agent_id}."
        return output_message, "true", EXECUTION_STATE_COMPLETED, partial(count_target, error_type)

    if current_state in ACQUISITION_FAILED_STATE_ERROR_TYPES:
        err_msg = data.get("error_message") or f"Acquisition ended in state {current_state}"
        output_message = f"File acquisition {acquisition_id} failed: {err_msg}"
        siemplify.LOGGER.error(output_message)
        get_counts = partial(count_target, ACQUISITION_FAILED_STATE_ERROR_TYPES[current_state])
        return output_message, "false", EXECUTION_STATE_FAILED, get_counts

    output_message = f"Acquisition {acquisition_id} is still {current_state}."
    siemplify.LOGGER.info(output_message)
    log_timeout_marker_once(siemplify, acq_context, partial(count_target, ErrorType.TIMEOUT))

    return output_message, json.dumps(acq_context), EXECUTION_STATE_INPROGRESS, count_target


@output_handler
def main(is_first_run=True) -> None:
    siemplify = SiemplifyAction()
    siemplify.script_name = f"{INTEGRATION_NAME} - {SCRIPT_NAME}"
    siemplify.LOGGER.info("================= Main - Param Init =================")

    try:
        api_root = extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name="API Root",
            is_mandatory=True,
            input_type=str,
        )
    except Exception as error:
        log_target_setup_error_summary(siemplify, error, ErrorType.CONFIGURATION_ERROR, is_first_run=is_first_run)
        raise
    try:
        username = extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name="Username",
            is_mandatory=True,
            input_type=str,
        )
    except Exception as error:
        log_target_setup_error_summary(siemplify, error, ErrorType.CONFIGURATION_ERROR, is_first_run=is_first_run)
        raise
    try:
        password = extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name="Password",
            is_mandatory=True,
            input_type=str,
        )
    except Exception as error:
        log_target_setup_error_summary(siemplify, error, ErrorType.CONFIGURATION_ERROR, is_first_run=is_first_run)
        raise
    try:
        verify_ssl = extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name="Verify SSL",
            default_value=False,
            input_type=bool,
        )
    except Exception as error:
        log_target_setup_error_summary(siemplify, error, ErrorType.CONFIGURATION_ERROR, is_first_run=is_first_run)
        raise

    try:
        agent_id_param = extract_action_param(
            siemplify,
            param_name="Agent Id",
            is_mandatory=False,
            input_type=str,
            print_value=True,
        )
    except Exception as error:
        log_target_setup_error_summary(siemplify, error, ErrorType.INVALID_INPUT, is_first_run=is_first_run)
        raise
    try:
        file_path_param = extract_action_param(
            siemplify,
            param_name="File Path",
            is_mandatory=bool(is_first_run),
            input_type=str,
            print_value=True,
        )
    except Exception as error:
        log_target_setup_error_summary(
            siemplify,
            error,
            ErrorType.INVALID_INPUT,
            agent_id_param=agent_id_param,
            is_first_run=is_first_run,
        )
        raise
    try:
        use_api_mode_param = extract_action_param(
            siemplify,
            param_name="Use API Mode",
            is_mandatory=False,
            input_type=bool,
            default_value=False,
            print_value=True,
        )
    except Exception as error:
        log_target_setup_error_summary(
            siemplify,
            error,
            ErrorType.INVALID_INPUT,
            agent_id_param=agent_id_param,
            is_first_run=is_first_run,
        )
        raise
    try:
        external_id_param = extract_action_param(
            siemplify,
            param_name="External Id",
            is_mandatory=False,
            input_type=str,
            print_value=True,
        )
    except Exception as error:
        log_target_setup_error_summary(
            siemplify,
            error,
            ErrorType.INVALID_INPUT,
            agent_id_param=agent_id_param,
            is_first_run=is_first_run,
        )
        raise

    status = EXECUTION_STATE_COMPLETED
    output_message = ""
    result_value = "false"
    hx_manager: FireEyeHXManager | None = None
    get_counts: Callable[[], SummaryCounts] | None = None
    _, supported_count, skipped = get_target_scope_counts(siemplify.target_entities, agent_id_param)
    targets = int(not is_first_run or bool(supported_count))
    error: Exception | None = None
    endpoint_failures = EndpointFailureTracker()

    try:
        hx_manager = FireEyeHXManager(
            api_root=api_root,
            username=username,
            password=password,
            verify_ssl=verify_ssl,
        )

        if is_first_run:
            output_message, result_value, status, get_counts = start_file_acquisition(
                siemplify,
                hx_manager,
                AcquisitionParams(
                    agent_id=agent_id_param,
                    file_path=file_path_param,
                    use_api_mode=use_api_mode_param,
                    external_id=external_id_param,
                    skipped=skipped,
                ),
                endpoint_failures,
            )
        else:
            acq_context_raw = extract_action_param(
                siemplify=siemplify,
                param_name="additional_data",
                default_value="{}",
                is_mandatory=False,
                input_type=str,
            )
            acq_context = json.loads(acq_context_raw)
            acq_context.setdefault("skipped_count", skipped)
            output_message, result_value, status, get_counts = poll_file_acquisition(
                siemplify,
                hx_manager,
                acq_context,
                endpoint_failures,
            )

    except Exception as e:
        error = e
        siemplify.LOGGER.exception(f"Failed to execute action! Error is {e}")
        status = EXECUTION_STATE_FAILED
        result_value = "false"
        output_message = f"Failed to execute action! Error is {e}"

    finally:
        try:
            if hx_manager is not None:
                hx_manager.logout()
        except Exception as e:
            siemplify.LOGGER.exception(f"Logging out failed. Error: {e}")

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}:")
    siemplify.LOGGER.info(f"Result Value: {result_value}")
    siemplify.LOGGER.info(f"Output Message: {output_message}")
    def resolve_failures(counts: SummaryCounts):
        current_error_type = counts.error_types[0] if counts.error_types else None
        return endpoint_failures.surviving(lambda _key: current_error_type)

    log_action_result_summary(
        siemplify,
        status,
        get_counts or (lambda: SummaryCounts(targets=targets, succeeded=0, skipped=skipped)),
        SummaryRunContext(
            error=error,
            fallback_error_type=ErrorType.INVALID_INPUT,
            resolve_endpoint_failures=resolve_failures,
        ),
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    is_first_run = len(sys.argv) < 3 or sys.argv[2] == "True"
    main(is_first_run)
