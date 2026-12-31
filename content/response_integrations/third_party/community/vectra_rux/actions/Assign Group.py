from __future__ import annotations

import json

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler

from ..core.constants import (
    ASSIGN_GROUP_SCRIPT_NAME,
    COMMON_ACTION_ERROR_MESSAGE,
    GROUP_TYPE_FIELD_MAPPING,
    RESULT_VALUE_FALSE,
    RESULT_VALUE_TRUE,
)
from ..core.GroupHTMLView import render_group_object_as_html
from ..core.UtilsManager import get_integration_params, process_action_parameter, validate_integer
from ..core.VectraRUXExceptions import (
    BadRequestException,
    InvalidIntegerException,
    ItemNotFoundException,
)
from ..core.VectraRUXManager import VectraRUXManager


@output_handler
def main() -> None:
    siemplify = SiemplifyAction()
    siemplify.script_name = ASSIGN_GROUP_SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # Configuration parameters
    api_root, client_id, client_secret = get_integration_params(siemplify)

    # Action parameters
    group_id = siemplify.extract_action_param(
        param_name="Group ID",
        input_type=str,
        is_mandatory=True,
    )
    members = siemplify.extract_action_param(
        param_name="Members",
        input_type=str,
        is_mandatory=True,
    )

    members = process_action_parameter(members)
    status = EXECUTION_STATE_COMPLETED
    result_value = RESULT_VALUE_TRUE
    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    try:
        group_id = validate_integer(group_id, zero_allowed=False, field_name="Group ID")
        vectra_manager = VectraRUXManager(
            api_root,
            client_id,
            client_secret,
            siemplify=siemplify,
        )

        group_assigned = vectra_manager.update_group_members(
            group_id,
            members,
            membership_action="append",
        )
        group_type = group_assigned.get("type")
        updated_group_members = group_assigned.get("members") or []
        group_members = [
            (
                member.get(GROUP_TYPE_FIELD_MAPPING[group_type])
                if GROUP_TYPE_FIELD_MAPPING[group_type] != group_type
                else member
            )
            for member in updated_group_members
        ]
        members_not_assigned = []
        members_assigned = []

        for member in members:
            if member not in group_members:
                members_not_assigned.append(member)
            else:
                members_assigned.append(member)

        if members == members_not_assigned:
            output_message = (
                f"No members were assigned to the {group_assigned.get('name')} group. Please provide valid members "
                f"of type {group_type} that exists."
            )
            result_value = RESULT_VALUE_FALSE
            status = EXECUTION_STATE_FAILED
        else:
            if members_not_assigned:
                output_message = (
                    f"Successfully assigned '{len(members_assigned)}' members to the {group_assigned.get('name')} "
                    f"group. However, the following members were not assigned: {', '.join(members_not_assigned)}. "
                    f"Please provide valid members of type {group_type} that exists."
                )
            else:
                output_message = (
                    f"Successfully assigned {len(members)} members to the {group_assigned.get('name')} group."
                )

            group_html_view = render_group_object_as_html(group_assigned, group_type)
            siemplify.result.add_html(
                "Group Details",
                "Assigned group members",
                group_html_view,
            )

        siemplify.result.add_result_json(json.dumps(group_assigned, indent=4))

    except InvalidIntegerException as e:
        output_message = str(e)
        result_value = RESULT_VALUE_FALSE
        status = EXECUTION_STATE_FAILED
        siemplify.LOGGER.error(output_message)
        siemplify.LOGGER.exception(e)
    except (BadRequestException, ItemNotFoundException) as e:
        output_message = str(e)
        result_value = RESULT_VALUE_FALSE
        status = EXECUTION_STATE_FAILED
        siemplify.LOGGER.error(output_message)
        siemplify.LOGGER.exception(e)
    except Exception as e:
        output_message = COMMON_ACTION_ERROR_MESSAGE.format(ASSIGN_GROUP_SCRIPT_NAME, e)
        result_value = RESULT_VALUE_FALSE
        status = EXECUTION_STATE_FAILED
        siemplify.LOGGER.error(output_message)
        siemplify.LOGGER.exception(e)

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}")
    siemplify.LOGGER.info(f"is_success: {result_value}")
    siemplify.LOGGER.info(f"Output Message: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
