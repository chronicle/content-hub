from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_activity_logs
from ..core.product import Figma
from ..core.session import FigmaSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: FigmaSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_activity_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: FigmaSession, action_output: MockActionOutput, product: Figma
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "error": False,
        "status": 200,
        "meta": {
            "activity_logs": [
                {
                    "id": "e1",
                    "timestamp": 1796119200,
                    "actor": {"type": "user", "id": "u1", "name": "Jane Doe", "email": "jane@example.com"},
                    "action": {"type": "fig_file_export", "details": {}},
                    "entity": {"type": "file", "id": "f1", "name": "Roadmap"},
                    "context": {"ip_address": "203.0.113.10"},
                }
            ],
            "cursor": "abc",
            "next_page": True,
        },
    })
    product.add_answer({
        "error": False,
        "status": 200,
        "meta": {
            "activity_logs": [
                {
                    "id": "e2",
                    "timestamp": 1796119100,
                    "actor": {"type": "user", "id": "u2", "name": "Sam Lee", "email": "sam@example.com"},
                    "action": {"type": "user_sign_in", "details": {}},
                    "entity": {"type": "user", "id": "u2", "name": "Sam Lee"},
                    "context": {"ip_address": "203.0.113.11"},
                }
            ],
            "cursor": "def",
            "next_page": False,
        },
    })
    run(search_activity_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 activity log events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v1/activity_logs" for r in calls)


def test_search_activity_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Figma
) -> None:
    product.add_answer(None)
    run(search_activity_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_activity_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_activity_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
