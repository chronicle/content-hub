from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_events
from ..core.product import Drata
from ..core.session import DrataSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: DrataSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_events_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: DrataSession, action_output: MockActionOutput, product: Drata
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": [
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000001",
                "type": "PUBLIC_API_KEY_CREATED",
                "category": "COMPANY",
                "source": "APP",
                "description": "Jane Doe created an API key",
                "status": None,
                "createdAt": "2026-12-01T10:00:00.000Z",
                "userId": 1001,
                "connectionId": None,
                "user": {"id": 1001, "email": "jane@example.com", "firstName": "Jane", "lastName": "Doe"},
                "metadata": {"note": "example"},
            }
        ],
        "pagination": {"cursor": "abc"},
    })
    product.add_answer({
        "data": [
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000002",
                "type": "USER_ROLE_CREATED",
                "category": "PERSONNEL",
                "source": "APP",
                "description": "Jane Doe gave the role Admin to Sam Roe",
                "status": None,
                "createdAt": "2026-12-01T10:05:00.000Z",
                "userId": 1001,
                "connectionId": None,
                "user": {"id": 1001, "email": "jane@example.com", "firstName": "Jane", "lastName": "Doe"},
                "metadata": {"note": "example"},
            }
        ],
        "pagination": {"cursor": None},
    })
    run(search_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/public/v2/events" for r in calls)


def test_search_events_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Drata
) -> None:
    product.add_answer(None)
    run(search_events, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
