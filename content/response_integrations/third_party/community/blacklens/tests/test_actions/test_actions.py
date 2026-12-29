from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_alerts
from ..core.product import Blacklens
from ..core.session import BlacklensSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: BlacklensSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_alerts_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: BlacklensSession, action_output: MockActionOutput, product: Blacklens
) -> None:
    product.add_answer({}, status=429)
    for body in [
        {
            "results": [
                {
                    "id": "7ea10c5d-559a-4c55-8608-2e060956de68",
                    "created_date": "2026-12-01T10:05:00.194393Z",
                    "updated_date": "2026-12-01T10:06:00.155874Z",
                    "name": "External Vulnerability Detected",
                    "type": "ExternalVulnerabilityDiscovered",
                    "severity": "high",
                    "status": "new",
                    "analysis": "completed",
                    "category": "vulnerability",
                }
            ],
            "pagination": {"page": 1, "next": "2"},
        },
        {
            "results": [
                {
                    "id": "7ea10c5d-559a-4c55-8608-2e060956de69",
                    "created_date": "2026-12-01T10:00:00.194393Z",
                    "updated_date": None,
                    "name": "Leaked Account Detected",
                    "type": "LeakedAccountDiscovered",
                    "severity": "medium",
                    "status": "new",
                    "analysis": "ongoing",
                    "category": "darknet",
                }
            ],
            "pagination": {"page": 2, "next": None},
        },
    ]:
        product.add_answer(body)
    run(search_alerts, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 alerts")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/api/v1/test-value/alert" for r in requests)


def test_search_alerts_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_alerts, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
