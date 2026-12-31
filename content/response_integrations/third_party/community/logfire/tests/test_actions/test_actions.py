from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import PydanticLogfire
from ..core.session import PydanticLogfireSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: PydanticLogfireSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries(
    run: Callable[..., None],
    script_session: PydanticLogfireSession,
    action_output: MockActionOutput,
    product: PydanticLogfire,
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer([
        {
            "id": "5f0c1a3e-0000-4000-8000-000000000001",
            "created_at": "2026-12-01T10:00:00.901406Z",
            "organization_name": "example",
            "project_name": None,
            "user_name": "jane-doe",
            "action": "FAILED_LOGIN",
            "resource_type": None,
            "record_id": None,
            "ip_address": "203.0.113.10",
        },
        {
            "id": "5f0c1a3e-0000-4000-8000-000000000002",
            "created_at": "2026-12-01T10:05:00.901406Z",
            "organization_name": "example",
            "project_name": "shop",
            "user_name": "jane-doe",
            "action": "INSERT",
            "resource_type": "read_tokens",
            "record_id": "tok-1",
            "ip_address": "203.0.113.10",
        },
    ])
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/api/v1/audit-logs/" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: PydanticLogfire
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
