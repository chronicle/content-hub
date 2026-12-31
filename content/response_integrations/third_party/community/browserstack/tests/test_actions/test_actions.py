from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import BrowserStack
from ..core.session import BrowserStackSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: BrowserStackSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries(
    run: Callable[..., None],
    script_session: BrowserStackSession,
    action_output: MockActionOutput,
    product: BrowserStack,
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "log_entries": [
            {
                "event_id": "25efb0b3-b103-4078-870b-000000000001",
                "date": NOW,
                "actor": {"name": "Jane Doe", "email": "jane@example.com", "role": "Owner", "team": "Example Corp"},
                "activity": {
                    "category": "accounts",
                    "activity_name": "failed_to_sign_in",
                    "detail": "Failed to sign in",
                },
                "location": "203.0.113.10",
            },
            {
                "event_id": "25efb0b3-b103-4078-870b-000000000002",
                "date": NOW,
                "actor": {"name": "Jane Doe", "email": "jane@example.com", "role": "Owner", "team": "Example Corp"},
                "activity": {
                    "category": "user_management",
                    "activity_name": "changed_role",
                    "detail": "Changed the role of sam@example.com",
                },
                "location": "203.0.113.10",
            },
        ]
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/audit/v1/logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: BrowserStack
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
