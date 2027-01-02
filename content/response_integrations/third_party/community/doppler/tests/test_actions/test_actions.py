from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_activity_logs
from ..core.product import Doppler
from ..core.session import DopplerSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: DopplerSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_activity_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: DopplerSession, action_output: MockActionOutput, product: Doppler
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_activity_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 activity log entries")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/v3/logs" for r in requests)


def test_search_activity_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_activity_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
