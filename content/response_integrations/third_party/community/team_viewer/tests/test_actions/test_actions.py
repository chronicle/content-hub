from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_event_log
from ..core.product import TeamViewer
from ..core.session import TeamViewerSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: TeamViewerSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_event_log_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: TeamViewerSession, action_output: MockActionOutput, product: TeamViewer
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "AuditEvents": [
            {
                "EventName": "StartedSession",
                "EventType": "Session",
                "Timestamp": "2026-12-01T10:00:00Z",
                "Author": {"AccountId": "u1", "AccountName": "Jane Doe", "Email": "jane@example.com"},
                "AffectedItem": "SRV-01",
                "RemotingSessionId": "s1",
                "EventDetails": [],
            }
        ],
        "ContinuationToken": "abc",
    })
    product.add_answer({
        "AuditEvents": [
            {
                "EventName": "ChangedPolicy",
                "EventType": "Policy",
                "Timestamp": "2026-12-01T10:10:00Z",
                "Author": {"AccountId": "u1", "AccountName": "Jane Doe", "Email": "jane@example.com"},
                "AffectedItem": "Servers",
                "EventDetails": [{"PropertyName": "Name", "OldValue": "a", "NewValue": "b"}],
            }
        ]
    })
    run(search_event_log, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/api/v1/EventLogging" for r in calls)


def test_search_event_log_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: TeamViewer
) -> None:
    product.add_answer(None)
    run(search_event_log, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_event_log_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_event_log, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
