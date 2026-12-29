from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from stripe.actions.search_events import SearchEvents

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from stripe.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "object": "list",
            "has_more": True,
            "data": [
                {
                    "id": "evt_2",
                    "object": "event",
                    "created": 1796119500,
                    "type": "radar.early_fraud_warning.created",
                    "livemode": True,
                    "data": {"object": {"id": "issfr_1", "fraud_type": "made_with_stolen_card"}},
                }
            ],
        },
        {
            "object": "list",
            "has_more": False,
            "data": [
                {
                    "id": "evt_1",
                    "object": "event",
                    "created": 1796119400,
                    "type": "payout.created",
                    "livemode": True,
                    "data": {"object": {"id": "po_1", "amount": 1000, "currency": "eur"}},
                }
            ],
        },
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 events")
    assert len(action.json_results) == 2
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/v1/events" for r in requests)


def test_search_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
