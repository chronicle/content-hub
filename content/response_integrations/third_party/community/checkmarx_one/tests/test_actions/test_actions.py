from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_events
from ..core.product import CheckmarxOne
from ..core.session import CheckmarxOneSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: CheckmarxOneSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_events_retries(
    run: Callable[..., None],
    script_session: CheckmarxOneSession,
    action_output: MockActionOutput,
    product: CheckmarxOne,
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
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
    })
    run(search_audit_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 audit events")
    assert len(action_output.results.json_output.json_result) == 1
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/api/audit-events/" for r in calls)


def test_search_audit_events_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: CheckmarxOne
) -> None:
    product.add_answer(None)
    run(search_audit_events, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
