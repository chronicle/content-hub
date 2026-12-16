# Copyright 2025 Google LLC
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

from soar_sdk.ScriptResult import (
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_FAILED,
)
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler
from TIPCommon.extraction import extract_action_param
from TIPCommon.rest.soar_api import rename_case

from ..core.constants import (
    NEW_NAME_PARAM,
    ONLY_IF_FIRST_ALERT_PARAM,
    SORT_BY_DETECTION_TIME,
    SORT_BY_PARAM,
)
from ..core.ToolsCommon import (
    ExecutionScope,
    get_execution_scope,
    sort_alerts,
    validate_sort_by,
)

SCRIPT_NAME: str = "ChangeCaseName"


@output_handler
def main() -> None:
    """Execute ChangeCaseName action."""
    siemplify = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME

    output_message = ""
    result_value = "false"
    status = EXECUTION_STATE_COMPLETED
    try:
        new_name: str = extract_action_param(
            siemplify,
            param_name=NEW_NAME_PARAM,
            default_value="",
            input_type=str,
            is_mandatory=False,
            print_value=True,
            remove_whitespaces=False,
        )
        only_if_first_alert: bool = extract_action_param(
            siemplify,
            param_name=ONLY_IF_FIRST_ALERT_PARAM,
            default_value=False,
            input_type=bool,
            is_mandatory=False,
            print_value=True,
        )
        raw_sort_by: str = extract_action_param(
            siemplify,
            param_name=SORT_BY_PARAM,
            default_value=SORT_BY_DETECTION_TIME,
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )

        change = True
        raw_scope = getattr(siemplify, "execution_scope", ExecutionScope.Alert.value)
        execution_scope = get_execution_scope(raw_scope, logger=siemplify.LOGGER)

        if execution_scope.value == ExecutionScope.Alert.value and only_if_first_alert:
            # Sort By only matters for the first-alert check, so an unused value
            # must not block an unconditional rename.
            sort_by: str = validate_sort_by(raw_sort_by)
            alerts = list(siemplify.case.alerts)
            if not alerts:
                change = False
            else:
                sorted_alerts = sort_alerts(alerts, sort_by=sort_by)
                first_alert = sorted_alerts[0]
                siemplify.LOGGER.info(
                    f"First alert determined by '{sort_by}': {first_alert.identifier} "
                    f"(current alert: {siemplify.current_alert.identifier})"
                )
                if siemplify.current_alert.identifier != first_alert.identifier:
                    change = False

        if change:
            if not new_name.strip():
                raise ValueError(
                    f"'{NEW_NAME_PARAM}' must be provided and cannot be empty."
                )
            rename_case(
                chronicle_soar=siemplify,
                case_id=siemplify.case_id,
                case_title=new_name,
            )

            if execution_scope.value == ExecutionScope.Alert.value:
                output_message = f"Case's title changed to: {new_name}"
            else:
                output_message = f"Case's title changed to: {new_name} for all alert(s)"
            result_value = "true"
        else:
            output_message = "Case's title not changed, not first alert in the case."
            result_value = "true"
    except Exception as e:
        output_message = f'Error executing action "{SCRIPT_NAME}". Reason: {e}'
        siemplify.LOGGER.exception(e)
        result_value = "false"
        status = EXECUTION_STATE_FAILED

    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
