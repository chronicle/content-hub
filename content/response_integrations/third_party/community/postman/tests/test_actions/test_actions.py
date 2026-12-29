from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from postman.actions.search_audit_logs import SearchAuditLogs

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from postman.tests.conftest import ProductSession

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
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
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditLogs, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 audit events")
    assert len(action.json_results) == 2
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/audit/logs" for r in requests)


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditLogs, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
