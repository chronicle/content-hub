from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_events
from ..core.product import Stripe
from ..core.session import StripeSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: StripeSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_events_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: StripeSession, action_output: MockActionOutput, product: Stripe
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 events")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/v1/events" for r in requests)


def test_search_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
