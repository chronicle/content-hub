from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from iru.actions.search_audit_events import SearchAuditEvents

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from iru.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "next": "https://example.api.kandji.io/api/v1/audit/events?cursor=abc",
            "previous": None,
            "results": [
                {
                    "id": "01JNM15XZVZ64S00H7BAZKHE4A",
                    "action": "update",
                    "occurred_at": "2026-12-01T10:00:00.090682Z",
                    "actor_id": "u1",
                    "actor_type": "user",
                    "target_id": "t1",
                    "target_type": "api_token",
                    "target_component": "",
                    "new_state": {"label": "Example token"},
                    "metadata": {},
                }
            ],
        },
        {
            "next": None,
            "previous": None,
            "results": [
                {
                    "id": "01JNGZW47KZKPXE1JWCFE4PHDW",
                    "action": "delete",
                    "occurred_at": "2026-12-01T09:00:00.253454Z",
                    "actor_id": "u1",
                    "actor_type": "user",
                    "target_id": "b1",
                    "target_type": "blueprint",
                    "target_component": "",
                    "new_state": {"name": "Retired Blueprint"},
                    "metadata": {},
                }
            ],
        },
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 audit events")
    assert len(action.json_results) == 2
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/v1/audit/events" for r in requests)


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
