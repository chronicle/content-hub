from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from checkmarx_one.actions.search_audit_events import SearchAuditEvents

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from checkmarx_one.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "events": [
                {
                    "eventDate": "2026-12-01T10:00:00Z",
                    "eventID": "e1",
                    "eventType": "sast-result.update",
                    "actionUserId": "u1",
                    "ipAddress": "203.0.113.10",
                }
            ],
            "totalFilteredCount": 1,
        }
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 audit events")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/audit-events/" for r in requests)


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
