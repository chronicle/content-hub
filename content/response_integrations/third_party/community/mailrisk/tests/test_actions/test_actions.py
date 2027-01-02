from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_email_events
from ..core.product import MailRisk
from ..core.session import MailRiskSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: MailRiskSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_email_events_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: MailRiskSession, action_output: MockActionOutput, product: MailRisk
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_email_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 email events")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/v1/events" for r in requests)


def test_search_email_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_email_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
