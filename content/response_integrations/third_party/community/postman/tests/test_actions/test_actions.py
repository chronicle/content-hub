from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Postman
from ..core.session import PostmanSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: PostmanSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: PostmanSession, action_output: MockActionOutput, product: Postman
) -> None:
    product.add_answer({}, status=429)
    for body in [
        {
            "nextCursor": 95427046,
            "trails": [
                {
                    "id": 95427047,
                    "ip": "203.0.113.10",
                    "action": "user.login_password_error",
                    "timestamp": NOW,
                    "message": "Jane Doe entered a wrong password.",
                    "data": {"actor": {"email": "jane@example.com"}},
                }
            ],
        },
        {
            "nextCursor": None,
            "trails": [
                {
                    "id": 95427046,
                    "ip": "203.0.113.10",
                    "action": "user.login_sso_success",
                    "timestamp": NOW,
                    "message": "Jane Doe signed in with SSO.",
                    "data": {"actor": {"email": "jane@example.com"}},
                },
                {
                    "id": 95427045,
                    "ip": "203.0.113.10",
                    "action": "user.logout",
                    "timestamp": "2020-01-01T10:00:00.000Z",
                    "message": "Jane Doe signed out.",
                    "data": {"actor": {"email": "jane@example.com"}},
                },
            ],
        },
    ]:
        product.add_answer(body)
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/audit/logs" for r in requests)


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
