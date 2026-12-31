from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import OneSignal
from ..core.session import OneSignalSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: OneSignalSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: OneSignalSession, action_output: MockActionOutput, product: OneSignal
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "audit_logs": [
            {
                "id": "a1",
                "organization_id": "o1",
                "app_id": "p1",
                "action": "segment.created",
                "occurred_at": "2026-12-01T10:22:01Z",
                "version": 1,
                "actor": {"type": "user", "id": "u1", "name": "Jane Doe", "email": "jane@example.com", "metadata": {}},
                "targets": [{"type": "segment", "id": "s1", "name": "Customers", "metadata": {}}],
                "context": {"ip": "203.0.113.42", "user_agent": "Mozilla/5.0", "country": "US", "metadata": {}},
                "metadata": {},
            }
        ],
        "has_more": True,
        "next_cursor": "abc",
    })
    product.add_answer({
        "audit_logs": [
            {
                "id": "a2",
                "organization_id": "o1",
                "action": "member.invited",
                "occurred_at": "2026-12-01T11:22:01Z",
                "version": 1,
                "actor": {"type": "user", "id": "u1", "name": "Jane Doe", "email": "jane@example.com", "metadata": {}},
                "targets": [],
                "metadata": {},
            }
        ],
        "has_more": False,
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/organizations/test-value/audit_logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: OneSignal
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
