"""Summarize IoC: one insight per IP, domain, URL and file-hash entity from what Enrich IoC, Get Risk Score and Get
WHOIS
left on it - no API call."""

from __future__ import annotations

import traceback

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler

from ..core.config import Config
from ..core.ioc_summary import summarize


@output_handler
def main() -> None:
    siemplify = SiemplifyAction()
    siemplify.script_name = Config.GC_SUMMARIZE_IOC_SCRIPT_NAME
    try:
        message, result_value, result = summarize(siemplify, Config.PROVIDER_NAME)
    except Exception as exc:  # noqa: BLE001 - a bug: the class only in run history, the stack in the log
        siemplify.LOGGER.error("Summarize IoC failed ({})\n{}".format(type(exc).__name__, traceback.format_exc()))
        siemplify.end(
            "Summarize IoC failed ({}); see the log.".format(type(exc).__name__), False, EXECUTION_STATE_FAILED
        )
        return
    siemplify.result.add_result_json(result)
    siemplify.end(message, result_value, EXECUTION_STATE_COMPLETED)


if __name__ == "__main__":
    main()
