from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from fusionauth.actions.search_audit_log import SearchAuditLog
from fusionauth.actions.search_login_records import SearchLoginRecords

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from fusionauth.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_login_records_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [{"logins": [{"instant": 1796119200000, "loginId": "jane@example.com", "ipAddress": "203.0.113.10"}]}]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchLoginRecords, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 login records")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/system/login-record/search" for r in requests)


def test_search_login_records_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchLoginRecords, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED


def test_search_audit_log_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "auditLogs": [
                {
                    "id": 11,
                    "insertInstant": 1796119200000,
                    "insertUser": "admin@example.com",
                    "message": "Created the API key",
                }
            ]
        }
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditLog, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 audit log entries")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/system/audit-log/search" for r in requests)


def test_search_audit_log_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditLog, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
