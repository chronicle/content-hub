from __future__ import annotations

from TIPCommon.extraction import extract_action_param

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler

from ..core.action_helpers import build_manager
from ..core.constants import SEARCH_GLOBAL_DATA_SCRIPT_NAME
from ..core.exceptions import FlareValidationException
from ..core.utils import (
    format_user_facing_error,
    parse_max_records,
    parse_optional_iso_date,
    split_csv_param,
)


@output_handler
def main() -> None:
    siemplify = SiemplifyAction()
    siemplify.script_name = SEARCH_GLOBAL_DATA_SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")
    status, result_value = EXECUTION_STATE_FAILED, False
    output_message = ""

    try:
        query = extract_action_param(siemplify, param_name="Query", print_value=True)
        categories = extract_action_param(siemplify, param_name="Categories", print_value=True)
        from_date = extract_action_param(siemplify, param_name="From Date", print_value=True)
        to_date = extract_action_param(siemplify, param_name="To Date", print_value=True)
        max_records = extract_action_param(siemplify, param_name="Max Records To Return", print_value=True)
        tenant_override = extract_action_param(siemplify, param_name="Tenant ID", print_value=True)
        limit = parse_max_records(max_records)
        start = parse_optional_iso_date(from_date, "From Date")
        end = parse_optional_iso_date(to_date, "To Date")
        if start and end and start > end:
            raise FlareValidationException("From Date must be earlier than To Date.")

        manager = build_manager(siemplify, tenant_override)
        siemplify.LOGGER.info("----------------- Main - Started -----------------")

        siemplify.LOGGER.warn("This search consumes Flare global search quota.")
        items = manager.search_global(
            (query or "").strip() or None,
            split_csv_param(categories),
            start,
            end,
            limit,
        )
        siemplify.result.add_result_json({"items": items, "count": len(items)})
        output_message = f"Global search returned {len(items)} result(s)."
        result_value = True
        status = EXECUTION_STATE_COMPLETED
    except Exception as exc:
        output_message = (
            f"Error executing action {SEARCH_GLOBAL_DATA_SCRIPT_NAME}. Reason: {format_user_facing_error(exc)}"
        )
        siemplify.LOGGER.exception(output_message)

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}")
    siemplify.LOGGER.info(f"Output Message: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
