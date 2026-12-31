from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_incidents
from ..core.product import Hoxhunt
from ..core.session import HoxhuntSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: HoxhuntSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_incidents_retries(
    run: Callable[..., None], script_session: HoxhuntSession, action_output: MockActionOutput, product: Hoxhunt
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": {
            "incidents": [
                {
                    "_id": "i1",
                    "humanReadableId": "INC-1",
                    "createdAt": "2026-12-01T09:00:00.000Z",
                    "updatedAt": NOW,
                    "state": "OPEN",
                    "severity": "MAJOR",
                    "policyName": "Credential phishing",
                    "threatCount": 12,
                    "globalThreatCount": 40,
                    "webUiUrl": "https://admin.hoxhunt.com/incidents/i1",
                    "socClassification": "MALICIOUS",
                    "escalation": None,
                }
            ]
        }
    })
    run(search_incidents, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 incidents")
    assert len(action_output.results.json_output.json_result) == 1
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/graphql-external" for r in calls)


def test_search_incidents_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Hoxhunt
) -> None:
    product.add_answer(None)
    run(search_incidents, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_incidents_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_incidents, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
