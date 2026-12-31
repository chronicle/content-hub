from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_activities
from ..core.product import NinjaOne
from ..core.session import NinjaOneSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: NinjaOneSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_activities_retries(
    run: Callable[..., None], script_session: NinjaOneSession, action_output: MockActionOutput, product: NinjaOne
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "lastActivityId": 11,
        "activities": [
            {
                "id": 11,
                "activityTime": 1796119200.0,
                "deviceId": 5,
                "severity": "NONE",
                "priority": "NONE",
                "activityType": "SYSTEM",
                "statusCode": "APP_USER_LOGGED_IN",
                "status": "Technician logged in",
                "activityResult": "SUCCESS",
                "userId": 2,
                "message": "Jane Doe logged in",
                "type": "System",
            }
        ],
    })
    run(search_activities, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 activities")
    assert len(action_output.results.json_output.json_result) == 1
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/v2/activities" for r in calls)


def test_search_activities_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: NinjaOne
) -> None:
    product.add_answer(None)
    run(search_activities, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_activities_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_activities, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
