from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_activities
from ..core.product import ClickHouseCloud
from ..core.session import ClickHouseCloudSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: ClickHouseCloudSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_activities_retries(
    run: Callable[..., None],
    script_session: ClickHouseCloudSession,
    action_output: MockActionOutput,
    product: ClickHouseCloud,
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "status": 200,
        "result": [
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000001",
                "createdAt": "2026-12-01T10:00:00Z",
                "type": "user_login_failed",
                "actorType": "user",
                "actorId": "u-1",
                "actorDetails": "jane@example.com",
                "actorIpAddress": "203.0.113.10",
                "organizationId": "7a1c1a3e-0000-4000-8000-000000000001",
                "userAgent": "Mozilla/5.0 (X11; Linux x86_64)",
            },
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000002",
                "createdAt": "2026-12-01T10:05:00Z",
                "type": "openapi_key_update",
                "actorType": "user",
                "actorId": "u-1",
                "actorDetails": "jane@example.com",
                "actorIpAddress": "203.0.113.10",
                "organizationId": "7a1c1a3e-0000-4000-8000-000000000001",
                "userAgent": "Mozilla/5.0 (X11; Linux x86_64)",
                "targetKeyId": "key-1",
                "keyUpdateType": "created",
            },
        ],
    })
    run(search_activities, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 activities")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/v1/organizations/test-value/activities" for r in calls)


def test_search_activities_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: ClickHouseCloud
) -> None:
    product.add_answer(None)
    run(search_activities, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_activities_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_activities, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
