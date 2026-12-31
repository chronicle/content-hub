from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Render
from ..core.session import RenderSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: RenderSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries(
    run: Callable[..., None], script_session: RenderSession, action_output: MockActionOutput, product: Render
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer([
        {
            "auditLog": {
                "id": "aud-1",
                "timestamp": "2026-12-01T10:00:00Z",
                "event": "LoginEvent",
                "status": "success",
                "actor": {"type": "user", "email": "jane@example.com", "id": "usr-1001"},
                "metadata": {},
            },
            "cursor": "c0",
        },
        {
            "auditLog": {
                "id": "aud-2",
                "timestamp": "2026-12-01T10:05:00Z",
                "event": "StartShellEvent",
                "status": "success",
                "actor": {"type": "user", "email": "jane@example.com", "id": "usr-1001"},
                "metadata": {
                    "service": "srv-123",
                    "instance": "srv-123-abc",
                    "source_ip": "203.0.113.10",
                    "user_agent": "OpenSSH_9.6",
                },
            },
            "cursor": "c1",
        },
    ])
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/v1/owners/test-value/audit-logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Render
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
