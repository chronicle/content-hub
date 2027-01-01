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

from soar_sdk.ScriptResult import (
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_FAILED,
)
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import EntityTypes
from soar_sdk.SiemplifyUtils import output_handler
from TIPCommon import extract_action_param, extract_configuration_param

from ..core.FireEyeHXManager import FireEyeHXManager, FireEyeHXNotFoundError
from ..core.UtilsManager import (
    EndpointFailureTracker,
    ErrorType,
    SummaryRunContext,
    build_operation_result_lookup,
    classify_exception,
    get_agent_lookup_failure_counts,
    get_operation_summary_counts,
    get_target_scope_counts,
    log_action_result_summary,
    log_target_setup_error_summary,
)

INTEGRATION_NAME = "FireEyeHX"
SCRIPT_NAME = "Check Containment Status"
SUPPORTED_ENTITIES = [EntityTypes.ADDRESS, EntityTypes.HOSTNAME]


@output_handler
def main() -> None:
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
        log_target_setup_error_summary(siemplify, error, ErrorType.CONFIGURATION_ERROR)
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
        log_target_setup_error_summary(siemplify, error, ErrorType.CONFIGURATION_ERROR)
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
        log_target_setup_error_summary(siemplify, error, ErrorType.CONFIGURATION_ERROR)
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
        log_target_setup_error_summary(siemplify, error, ErrorType.CONFIGURATION_ERROR)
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
        log_target_setup_error_summary(siemplify, error, ErrorType.INVALID_INPUT)
        raise

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    status = EXECUTION_STATE_COMPLETED
    output_message = ""
    result_value = "false"
    operation_results = {}
    host_info = None
    hx_manager: FireEyeHXManager | None = None
    lookup_failed = False
    _, supported_count, skipped = get_target_scope_counts(siemplify.target_entities, agent_id_param)
    targets = int(bool(supported_count))
    error: Exception | None = None
    endpoint_failures = EndpointFailureTracker()

    try:
        hx_manager = FireEyeHXManager(
            api_root=api_root,
            username=username,
            password=password,
            verify_ssl=verify_ssl,
        )

        agent_id = hx_manager.resolve_agent_id_from_entities(
            target_entities=siemplify.target_entities,
            agent_id_param=agent_id_param,
        )

        if not agent_id:
            output_message = "No Agent ID was provided or could be resolved from entities."
            status = EXECUTION_STATE_FAILED
            result_value = "false"
            lookup_failed = True
        else:
            try:
                host_info = hx_manager.get_host_by_agent_id(agent_id)
            except FireEyeHXNotFoundError:
                pass
            except Exception:
                pass

            try:
                state = getattr(host_info, "containment_state", None)
                if not state:
                    containment_data = hx_manager.get_containment_status(agent_id)
                    state = (
                        containment_data.get("state", "unknown")
                        if isinstance(containment_data, dict)
                        else str(containment_data)
                    )
                if state == "normal":
                    state = "uncontained"
                output_message = f"Host with Agent ID {agent_id} containment status: {state}"
                result_value = state
                endpoint_failures.discard(agent_id)
                operation_results[agent_id] = {
                    "operation": "containment_status",
                    "result": "success",
                    "status": state,
                    "reason": None,
                }
            except Exception as e:
                output_message = f"Failed to get containment status for Agent ID: {agent_id}. Error: {e}"
                status = EXECUTION_STATE_FAILED
                result_value = "false"
                error_type = classify_exception(e)[0]
                endpoint_failures.record(agent_id, error_type, e)
                operation_results[agent_id] = {
                    "operation": "containment_status",
                    "result": "failure",
                    "status": "failed",
                    "reason": str(e),
                    "error_type": error_type,
                }

        json_result = {
            "operation_results": operation_results,
            "device_metadata": host_info.raw_data if host_info and hasattr(host_info, "raw_data") else {},
        }
        siemplify.result.add_result_json(json_result)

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
    def resolve_failures(counts):
        if lookup_failed:
            lookup_error_type = counts.error_types[0] if counts.error_types else None
            return endpoint_failures.surviving(
                lambda key: lookup_error_type if isinstance(key, tuple) and key[0] == "agent_lookup" else None
            )
        return endpoint_failures.surviving(build_operation_result_lookup(operation_results))

    log_action_result_summary(
        siemplify,
        status,
        lambda: (
            get_agent_lookup_failure_counts(
                siemplify.target_entities,
                hx_manager.lookup_errors if hx_manager is not None else (),
                skipped,
                endpoint_failures=endpoint_failures,
            )
            if lookup_failed
            else dataclasses.replace(get_operation_summary_counts(operation_results, targets), skipped=skipped)
        ),
        SummaryRunContext(
            error=error,
            fallback_error_type=ErrorType.INVALID_INPUT,
            resolve_endpoint_failures=resolve_failures,
        ),
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
