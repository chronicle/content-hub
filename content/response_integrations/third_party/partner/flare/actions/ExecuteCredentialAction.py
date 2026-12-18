from __future__ import annotations

from TIPCommon.extraction import extract_action_param

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler

from ..core.action_helpers import build_manager
from ..core.constants import EXECUTE_CREDENTIAL_ACTION_SCRIPT_NAME
from ..core.utils import format_user_facing_error, require_non_empty, split_csv_param


@output_handler
def main() -> None:
    siemplify = SiemplifyAction()
    siemplify.script_name = EXECUTE_CREDENTIAL_ACTION_SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")
    status, result_value = EXECUTION_STATE_FAILED, False
    output_message = ""

    try:
        action_type = extract_action_param(siemplify, param_name="Action Type", is_mandatory=True, print_value=True)
        credential_ids = extract_action_param(siemplify, param_name="Credential IDs", is_mandatory=True, print_value=True)
        tenant_override = extract_action_param(siemplify, param_name="Tenant ID", print_value=True)
        action_type = require_non_empty(action_type, "Action Type")
        credential_ids = require_non_empty(credential_ids, "Credential IDs")

        manager = build_manager(siemplify, tenant_override)
        siemplify.LOGGER.info("----------------- Main - Started -----------------")

        ids = split_csv_param(credential_ids)
        response, hashes = manager.execute_credential_action(action_type, ids)
        siemplify.result.add_result_json({
            "action": action_type,
            "credential_hashes": hashes,
            "response": response,
        })
        output_message = (
            f"Successfully applied action '{action_type}' to {len(hashes)} Flare credential(s)."
        )
        result_value = True
        status = EXECUTION_STATE_COMPLETED
    except Exception as exc:
        output_message = (
            f"Error executing action {EXECUTE_CREDENTIAL_ACTION_SCRIPT_NAME}. Reason: {format_user_facing_error(exc)}"
        )
        siemplify.LOGGER.exception(output_message)

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}")
    siemplify.LOGGER.info(f"Output Message: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
