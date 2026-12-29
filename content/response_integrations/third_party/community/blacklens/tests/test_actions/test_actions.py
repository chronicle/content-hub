from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from blacklens.actions.search_alerts import SearchAlerts

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from blacklens.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_alerts_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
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
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAlerts, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 alerts")
    assert len(action.json_results) == 2
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/v1/test-value/alert" for r in requests)


def test_search_alerts_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAlerts, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
