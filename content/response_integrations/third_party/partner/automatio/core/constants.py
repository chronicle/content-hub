"""Constants shared by the Automatio actions."""

from __future__ import annotations

INTEGRATION_IDENTIFIER = "Automatio"
INTEGRATION_DISPLAY_NAME = "Automatio"
USER_AGENT = "automatio-google-secops/1.0"

PING_SCRIPT_NAME = f"{INTEGRATION_DISPLAY_NAME} - Ping"
SEARCH_WEB_SCRIPT_NAME = f"{INTEGRATION_DISPLAY_NAME} - Search Web"
READ_WEB_PAGE_SCRIPT_NAME = f"{INTEGRATION_DISPLAY_NAME} - Read Web Page"
CAPTURE_WEB_PAGE_SCRIPT_NAME = f"{INTEGRATION_DISPLAY_NAME} - Capture Web Page"
RUN_AGENT_TASK_SCRIPT_NAME = f"{INTEGRATION_DISPLAY_NAME} - Run Agent Task"
GET_AGENT_TASK_SCRIPT_NAME = f"{INTEGRATION_DISPLAY_NAME} - Get Agent Task"

DEFAULT_API_ROOT = "https://automatio.ai"
REQUEST_TIMEOUT_SECONDS = 60
# A page is loaded on Automatio's servers, which may take over a minute for a slow one.
TOOL_TIMEOUT_SECONDS = 190
MAX_IMAGE_BYTES = 20 * 1024 * 1024

DEFAULT_MAX_RESULTS = 10
DEVICES = ("desktop", "tablet", "mobile")

# The polling stops this long before the platform would end the action, so that the analyst still gets the task ID.
DEADLINE_MARGIN_MS = 60_000

# Why a completed task ended before the agent was done. The answer is then only a part of the work.
STOPPED_EARLY = {
    "credit_limit": "The task reached its credit limit, so the answer may be incomplete.",
    "account_credits": "The account ran out of credits, so the answer may be incomplete.",
    "step_limit": "The task reached its step limit, so the answer may be incomplete.",
    "access_ended": "The API key lost its access during the task, so the answer may be incomplete.",
    "answer_cut_off": "The answer was cut off because it was too long.",
}
STOPPED_EARLY_OTHER = "The task ended early, so the answer may be incomplete."
RESULT_WITHHELD = (
    "Automatio kept the answer back because the task used the account owner's Google data. Read it in Automatio."
)
