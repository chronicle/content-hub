from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from salesforce_marketing_cloud.actions.search_audit_events import SearchAuditEvents
from salesforce_marketing_cloud.actions.search_security_events import SearchSecurityEvents

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from salesforce_marketing_cloud.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_security_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "page": 1,
            "pageSize": 1000,
            "count": 1,
            "items": [
                {
                    "id": 3784335848,
                    "createdDate": "2026-12-01T04:00:00.667",
                    "memberId": 1,
                    "enterpriseId": 1,
                    "employee": {"employeeName": "Jane Doe"},
                    "ipAddress": "203.0.113.10",
                    "eventType": {"id": 1, "name": "Login"},
                    "loginStatus": {"id": 0, "name": "Login Successful"},
                }
            ],
        },
        {"page": 2, "pageSize": 1000, "count": 1, "items": []},
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchSecurityEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 security events")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/data/v1/audit/securityEvents" for r in requests)


def test_search_security_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchSecurityEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED


def test_search_audit_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "page": 1,
            "pageSize": 1000,
            "count": 1,
            "items": [
                {
                    "id": "a1",
                    "createdDate": "2026-12-01T04:00:00.667",
                    "memberId": 1,
                    "enterpriseId": 1,
                    "employee": {"employeeName": "Jane Doe"},
                    "objectType": {"id": 1, "name": "Data Extension"},
                    "operation": {"id": 2, "name": "Delete"},
                    "object": {"id": "o1", "name": "Customers"},
                }
            ],
        },
        {"page": 2, "pageSize": 1000, "count": 1, "items": []},
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 audit events")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/data/v1/audit/auditEvents" for r in requests)


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
