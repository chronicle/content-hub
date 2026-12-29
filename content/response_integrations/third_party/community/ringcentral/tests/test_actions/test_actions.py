from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from ringcentral.actions.search_audit_trail import SearchAuditTrail

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from ringcentral.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _posts(session: ProductSession) -> list[Any]:
    return [
        r.request
        for r in session.request_history
        if r.request.method.value == "POST" and not r.request.url.path.endswith("/token")
    ]


def test_search_audit_trail_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "records": [
                {
                    "id": "9835bead-1",
                    "eventTime": "2026-12-01T10:10:00.000Z",
                    "initiator": {"name": "Jane Doe", "role": "Super Admin"},
                    "actionId": "CHANGE_SECRET_INFO",
                    "eventType": "UPDATE",
                    "target": {"objectType": "Extension", "name": "Sam Smith"},
                    "clientIp": "203.0.113.10",
                }
            ],
            "paging": {"page": 1, "perPage": 200},
        }
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditTrail, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 audit records")
    assert len(action.json_results) == 1
    requests = _posts(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/restapi/v1.0/account/~/audit-trail/search" for r in requests)


def test_search_audit_trail_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditTrail, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
