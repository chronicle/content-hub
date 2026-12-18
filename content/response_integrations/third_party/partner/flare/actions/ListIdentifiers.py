from __future__ import annotations

from TIPCommon.extraction import extract_action_param

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler

from ..core.action_helpers import build_manager
from ..core.constants import IDENTIFIER_TYPE_OPTIONS, LIST_IDENTIFIERS_SCRIPT_NAME
from ..core.exceptions import FlareValidationException
from ..core.utils import format_user_facing_error, parse_max_records, split_csv_param


def _parse_identifier_status(value):
    """Map Status dropdown to Flare is_disabled.

    All → omit filter (None); Active → False; Inactive → True.
    """
    text = str(value or "").strip().lower()
    if not text or text in ("all", "both", "any"):
        return None
    if text in ("active", "enabled"):
        return False
    if text in ("inactive", "disabled", "not active", "unactive"):
        return True
    raise FlareValidationException(
        "Status must be 'All', 'Active' (is_disabled=false), or 'Inactive' (is_disabled=true)."
    )


def _parse_identifier_types(value):
    """Map Type multi-select to Flare types= values, or None when All/empty.

    Accepts a single value, CSV, or a JSON array from multi_choice_parameter.
    """
    selected = []
    for item in split_csv_param(value):
        text = str(item or "").strip()
        if not text or text.lower() in ("all", "any"):
            continue
        normalized = text.lower()
        if normalized not in IDENTIFIER_TYPE_OPTIONS:
            raise FlareValidationException(
                f"Unsupported Type '{text}'. Use one of: All, {', '.join(IDENTIFIER_TYPE_OPTIONS)}."
            )
        selected.append(normalized)
    return selected or None


@output_handler
def main() -> None:
    siemplify = SiemplifyAction()
    siemplify.script_name = LIST_IDENTIFIERS_SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")
    status, result_value = EXECUTION_STATE_FAILED, False
    output_message = ""

    try:
        identifier_type = extract_action_param(siemplify, param_name="Type", default_value="", print_value=True)
        identifier_status = extract_action_param(siemplify, param_name="Status", default_value="All", print_value=True
        )
        max_records = extract_action_param(siemplify, param_name="Max Records To Return", print_value=True)
        tenant_override = extract_action_param(siemplify, param_name="Tenant ID", print_value=True)
        limit = parse_max_records(max_records, default=20)
        type_filters = _parse_identifier_types(identifier_type)
        is_disabled = _parse_identifier_status(identifier_status)

        manager = build_manager(siemplify, tenant_override)
        siemplify.LOGGER.info("----------------- Main - Started -----------------")

        items = manager.list_identifiers(type_filters, is_disabled, limit)
        siemplify.result.add_result_json({
            "items": items,
            "count": len(items),
            "types": type_filters,
            "is_disabled": is_disabled,
        })
        output_message = f"Successfully retrieved {len(items)} Flare identifier(s)."
        result_value = True
        status = EXECUTION_STATE_COMPLETED
    except Exception as exc:
        output_message = (
            f"Error executing action {LIST_IDENTIFIERS_SCRIPT_NAME}. Reason: {format_user_facing_error(exc)}"
        )
        siemplify.LOGGER.exception(output_message)

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(f"Status: {status}, Result: {result_value}")
    siemplify.LOGGER.info(f"Output Message: {output_message}")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
