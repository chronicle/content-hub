from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from doppler.actions.search_activity_logs import SearchActivityLogs

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from doppler.tests.conftest import ProductSession

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_activity_logs_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "page": 1,
            "logs": [
                {
                    "id": "ZbDEAEqJEQI9kbTuFLIBHE0J",
                    "text": "Updated secrets in backend / prd",
                    "created_at": NOW,
                    "enclave_project": "backend",
                    "enclave_environment": "prd",
                    "enclave_config": "prd",
                    "user": {"email": "jane@example.com", "name": "Jane Doe"},
                }
            ],
        },
        {
            "page": 2,
            "logs": [
                {
                    "id": "ZbDEAEqJEQI9kbTuFLIBHE0K",
                    "text": "Created project backend",
                    "created_at": NOW,
                    "enclave_project": "backend",
                    "user": {"email": "jane@example.com", "name": "Jane Doe"},
                },
                {
                    "id": "ZbDEAEqJEQI9kbTuFLIBHE0L",
                    "text": "Invited a user",
                    "created_at": "2020-01-01T10:00:00.000Z",
                    "user": {"email": "sam@example.com", "name": "Sam Smith"},
                },
            ],
        },
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchActivityLogs, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 activity log entries")
    assert len(action.json_results) == 2
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/v3/logs" for r in requests)


def test_search_activity_logs_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchActivityLogs, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
