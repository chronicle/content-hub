from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import CodeRabbit
from ..core.session import CodeRabbitSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: CodeRabbitSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: CodeRabbitSession, action_output: MockActionOutput, product: CodeRabbit
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": [
            {
                "id": "aud-3",
                "action": "repository_delete",
                "actionLabel": "Repository delete",
                "resourceType": "repository",
                "resourceTypeLabel": "Repository",
                "resourceSummary": "example/shop",
                "actor": {"name": "jane-doe", "subtitle": "Admin", "isBot": False, "avatarUrl": None},
                "metadata": {"note": "example"},
                "ipAddress": "203.0.113.10",
                "createdAt": "2026-12-01T10:10:00.000Z",
                "relativeTime": "1d ago",
            }
        ],
        "pagination": {"page": 1, "has_next_page": True},
    })
    product.add_answer({
        "data": [
            {
                "id": "aud-2",
                "action": "user_role_update",
                "actionLabel": "User role update",
                "resourceType": "user_role",
                "resourceTypeLabel": "User role",
                "resourceSummary": "sam-roe",
                "actor": {"name": "jane-doe", "subtitle": "Admin", "isBot": False, "avatarUrl": None},
                "metadata": {"note": "example"},
                "ipAddress": "203.0.113.10",
                "createdAt": "2026-12-01T10:05:00.000Z",
                "relativeTime": "1d ago",
            }
        ],
        "pagination": {"page": 2, "has_next_page": False},
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v1/audit-logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: CodeRabbit
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
