from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Make
from ..core.session import MakeSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: MakeSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries(
    run: Callable[..., None], script_session: MakeSession, action_output: MockActionOutput, product: Make
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "auditLogs": [
            {
                "uuid": "3f2b8c1e",
                "createdAt": "2026-12-01T10:00:02Z",
                "triggeredAt": "2026-12-01T10:00:00Z",
                "organizationId": 12345,
                "organization": {"id": 12345, "name": "Example"},
                "eventName": "key_created",
                "team": {"id": 678, "name": "Marketing"},
                "actor": {"id": 42, "name": "Jane Doe", "email": "jane@example.com"},
                "targetId": "987",
                "imtId": "1796119200000_abc",
            }
        ],
        "pg": {"sortBy": "triggeredAt", "sortDir": "desc", "limit": 1000},
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 audit logs")
    assert len(action_output.results.json_output.json_result) == 1
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/api/v2/audit-logs/v2/organization/test-value" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Make
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
