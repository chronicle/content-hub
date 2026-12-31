from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_events
from ..core.product import Smartsheet
from ..core.session import SmartsheetSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: SmartsheetSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_events_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: SmartsheetSession, action_output: MockActionOutput, product: Smartsheet
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "nextStreamPosition": "abc",
        "moreAvailable": True,
        "data": [
            {
                "eventId": "e0",
                "objectType": "SHEET",
                "action": "UPDATE",
                "eventTimestamp": "2020-01-01T10:00:00Z",
                "requestUserId": 1,
                "source": "WEB_APP",
                "additionalDetails": {},
            },
            {
                "eventId": "e1",
                "objectType": "ACCESS_TOKEN",
                "action": "AUTHORIZE",
                "objectIdStr": "123",
                "eventTimestamp": NOW,
                "requestUserId": 133445566778,
                "source": "WEB_APP",
                "additionalDetails": {
                    "emailAddress": "jane@example.com",
                    "sourceIpAddress": "203.0.113.10",
                    "tokenName": "my_token",
                },
            },
        ],
    })
    product.add_answer({
        "nextStreamPosition": "def",
        "moreAvailable": False,
        "data": [
            {
                "eventId": "e2",
                "objectType": "SHEET",
                "action": "UPDATE",
                "objectIdStr": "124",
                "eventTimestamp": NOW,
                "requestUserId": 133445566778,
                "source": "WEB_APP",
                "additionalDetails": {},
            }
        ],
    })
    run(search_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/2.0/events" for r in calls)


def test_search_events_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Smartsheet
) -> None:
    product.add_answer(None)
    run(search_events, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
