from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import ClickUp
from ..core.session import ClickUpSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: ClickUpSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: ClickUpSession, action_output: MockActionOutput, product: ClickUp
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": [
            {
                "appName": "auth",
                "auditEventId": "evt-3",
                "eventType": "CHANGE_USER_ROLE",
                "eventStatus": "success",
                "startTime": "2026-12-01T10:10:00.000Z",
                "startTimestamp": 1796119800000,
                "endTime": "2026-12-01T10:10:00.000Z",
                "endTimestamp": 1796119800000,
                "traceId": "trace-3",
                "workspaceId": 9001,
                "userId": 182,
                "title": "Change User Role",
                "eventData": {"note": "example"},
                "errorMessage": "",
            }
        ],
        "next_cursor": "abc",
    })
    product.add_answer({
        "data": [
            {
                "appName": "auth",
                "auditEventId": "evt-2",
                "eventType": "USER_LOGIN",
                "eventStatus": "failed",
                "startTime": "2026-12-01T10:05:00.000Z",
                "startTimestamp": 1796119500000,
                "endTime": "2026-12-01T10:05:00.000Z",
                "endTimestamp": 1796119500000,
                "traceId": "trace-2",
                "workspaceId": 9001,
                "userId": 182,
                "title": "User Login",
                "eventData": {"note": "example"},
                "errorMessage": "Wrong password",
            }
        ],
        "next_cursor": "",
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/api/v3/workspaces/test-value/auditlogs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: ClickUp
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
