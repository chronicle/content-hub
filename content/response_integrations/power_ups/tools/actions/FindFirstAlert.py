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

from typing import TYPE_CHECKING

from soar_sdk.ScriptResult import (
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_FAILED,
)
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler
from TIPCommon.extraction import extract_action_param

from ..core.constants import (
    SORT_BY_CREATION_TIME,
    SORT_BY_DETECTION_TIME,
    SORT_BY_PARAM,
)
from ..core.ToolsCommon import (
    ExecutionScope,
    get_case_alerts,
    get_execution_scope,
    sort_alerts,
    validate_sort_by,
)

if TYPE_CHECKING:
    from soar_sdk.SiemplifyDataModel import AlertInfo

SCRIPT_NAME: str = "FindFirstAlert"


def _format_alert_timestamp(alert: AlertInfo, sort_by: str) -> str:
    """Format alert timestamp details according to the selected sort criterion."""
    if sort_by == SORT_BY_DETECTION_TIME:
        return f"Detected at: {alert.detected_time} (Created at: {alert.creation_time})"
    return f"Created at: {alert.creation_time}"


@output_handler
def main() -> None:
    siemplify: SiemplifyAction = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME

    output_message: str = ""
    result_value: str = "false"
    status: int = EXECUTION_STATE_COMPLETED

    try:
        raw_sort_by: str = extract_action_param(
            siemplify,
            param_name=SORT_BY_PARAM,
            default_value=SORT_BY_CREATION_TIME,
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        sort_by: str = validate_sort_by(raw_sort_by)

        raw_scope = getattr(siemplify, "execution_scope", ExecutionScope.Alert.value)
        execution_scope = get_execution_scope(raw_scope, logger=siemplify.LOGGER)

        if execution_scope.value == ExecutionScope.Case.value:
            alerts = get_case_alerts(siemplify)
        else:
            alerts = list(siemplify.case.alerts)

        if not alerts:
            siemplify.end("No alerts found in the case.", "false", status)
            return

        sorted_alerts = sort_alerts(alerts, sort_by=sort_by)
        first_alert: AlertInfo = sorted_alerts[0]

        if execution_scope.value == ExecutionScope.Alert.value:
            output_message = (
                f"First alert is: {first_alert.identifier} "
                f"{_format_alert_timestamp(first_alert, sort_by)}\n"
                f"This alert is: {siemplify.current_alert.identifier}. "
                f"{_format_alert_timestamp(siemplify.current_alert, sort_by)}\n\n"
            )
            if siemplify.current_alert.identifier == first_alert.identifier:
                output_message += "This is the first alert."
                result_value = siemplify.current_alert.identifier
            else:
                output_message += "This is NOT the first alert."
                result_value = "false"
        else:
            output_message = (
                f"First alert of the case is: {first_alert.identifier} "
                f"{_format_alert_timestamp(first_alert, sort_by)}\n"
            )
            result_value = first_alert.identifier
    except Exception as e:
        output_message = f'Error executing action "{SCRIPT_NAME}". Reason: {e}'
        siemplify.LOGGER.exception(e)
        result_value = "false"
        status = EXECUTION_STATE_FAILED

    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
