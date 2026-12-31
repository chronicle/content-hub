from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_activity_log
from ..core.product import Calendly
from ..core.session import CalendlySession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: CalendlySession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_activity_log_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: CalendlySession, action_output: MockActionOutput, product: Calendly
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "collection": [
            {
                "occurred_at": "2026-12-01T10:00:00.678Z",
                "uri": "https://api.calendly.com/activity_log_entries/A1",
                "namespace": "User",
                "action": "Add",
                "fully_qualified_name": "User.Add",
                "actor": {
                    "uri": "https://api.calendly.com/users/U1",
                    "type": "User",
                    "display_name": "Jane Doe",
                    "alternative_identifier": "jane@example.com",
                },
                "details": {},
                "organization": "https://api.calendly.com/organizations/O1",
            }
        ],
        "pagination": {"count": 1, "next_page_token": "abc"},
    })
    product.add_answer({
        "collection": [
            {
                "occurred_at": "2026-12-01T09:00:00.678Z",
                "uri": "https://api.calendly.com/activity_log_entries/A2",
                "namespace": "User",
                "action": "Add",
                "fully_qualified_name": "User.Add",
                "actor": {
                    "uri": "https://api.calendly.com/users/U1",
                    "type": "User",
                    "display_name": "Jane Doe",
                    "alternative_identifier": "jane@example.com",
                },
                "details": {},
                "organization": "https://api.calendly.com/organizations/O1",
            }
        ],
        "pagination": {"count": 1, "next_page_token": None},
    })
    run(search_activity_log, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 activity log entries")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/activity_log_entries" for r in calls)


def test_search_activity_log_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Calendly
) -> None:
    product.add_answer(None)
    run(search_activity_log, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_activity_log_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_activity_log, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
