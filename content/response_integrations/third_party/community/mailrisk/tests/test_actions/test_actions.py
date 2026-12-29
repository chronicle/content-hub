from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from mailrisk.actions.search_email_events import SearchEmailEvents

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from mailrisk.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_email_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "data": [
                {
                    "event_id": 9001,
                    "event": "email_reported",
                    "email_id": 1698,
                    "created_at": "2026-12-01 10:00:00",
                    "email": {
                        "id": 1698,
                        "subject": "Update your payment information",
                        "from_email": "invoice@billing.example.net",
                        "originating_ip": "203.0.113.10",
                        "risk": 3,
                        "category": "phishing",
                    },
                }
            ]
        }
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchEmailEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 email events")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/v1/events" for r in requests)


def test_search_email_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchEmailEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
