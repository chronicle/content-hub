from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import OpenAi
from ..core.session import OpenAiSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: OpenAiSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: OpenAiSession, action_output: MockActionOutput, product: OpenAi
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "object": "list",
        "data": [
            {
                "id": "audit_log-1",
                "type": "api_key.created",
                "effective_at": 1796119200,
                "actor": {
                    "type": "session",
                    "session": {"user": {"id": "user-1", "email": "jane@example.com"}, "ip_address": "203.0.113.10"},
                },
                "api_key.created": {"id": "key_1", "data": {"scopes": ["resource.operation"]}},
            }
        ],
        "first_id": "audit_log-1",
        "last_id": "audit_log-1",
        "has_more": True,
    })
    product.add_answer({
        "object": "list",
        "data": [
            {
                "id": "audit_log-0",
                "type": "login.failed",
                "effective_at": 1796119100,
                "actor": {
                    "type": "session",
                    "session": {"user": {"id": "user-2", "email": "sam@example.com"}, "ip_address": "203.0.113.11"},
                },
                "login.failed": {"error_code": "e", "error_message": "m"},
            }
        ],
        "first_id": "audit_log-0",
        "last_id": "audit_log-0",
        "has_more": False,
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v1/organization/audit_logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: OpenAi
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
