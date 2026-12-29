from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from netbird.actions.search_audit_events import SearchAuditEvents

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from netbird.tests.conftest import ProductSession

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        [
            {
                "id": "10",
                "timestamp": NOW,
                "activity": "Policy created",
                "activity_code": "policy.add",
                "initiator_id": "u1",
                "initiator_name": "Jane Doe",
                "initiator_email": "jane@example.com",
                "target_id": "p1",
                "meta": {"name": "Admins to servers"},
            },
            {
                "id": "9",
                "timestamp": "2020-01-01T10:00:00.473542Z",
                "activity": "User deleted",
                "activity_code": "user.delete",
                "initiator_id": "u1",
                "initiator_name": "Jane Doe",
                "initiator_email": "jane@example.com",
                "target_id": "u2",
                "meta": {},
            },
        ]
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 audit events")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/events/audit" for r in requests)


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
