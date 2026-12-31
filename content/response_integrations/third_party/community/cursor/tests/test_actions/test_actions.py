from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Cursor
from ..core.session import CursorSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: CursorSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: CursorSession, action_output: MockActionOutput, product: Cursor
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "events": [
            {
                "event_id": "3b6d",
                "timestamp": "2026-12-01T10:15:00.000Z",
                "ip_address": "203.0.113.10",
                "user_email": "jane@example.com",
                "event_type": "login",
                "application_type": "cursor",
                "event_data": {"success": True},
            }
        ],
        "pagination": {
            "page": 1,
            "pageSize": 1,
            "totalCount": 2,
            "totalPages": 2,
            "hasNextPage": True,
            "hasPreviousPage": False,
        },
    })
    product.add_answer({
        "events": [
            {
                "event_id": "8a1f",
                "timestamp": "2026-12-01T10:30:00.000Z",
                "ip_address": "203.0.113.10",
                "user_email": "jane@example.com",
                "event_type": "add_user",
                "application_type": "cursor",
                "event_data": {"role": "member"},
            }
        ],
        "pagination": {
            "page": 2,
            "pageSize": 1,
            "totalCount": 2,
            "totalPages": 2,
            "hasNextPage": False,
            "hasPreviousPage": True,
        },
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/teams/audit-logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Cursor
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
