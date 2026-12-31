from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_events
from ..core.product import NewRelic
from ..core.session import NewRelicSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: NewRelicSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_audit_events_retries(
    run: Callable[..., None], script_session: NewRelicSession, action_output: MockActionOutput, product: NewRelic
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": {
            "actor": {
                "account": {
                    "nrql": {
                        "results": [
                            {
                                "id": "5f0c1a3e-0000-4000-8000-000000000001",
                                "timestamp": 1796119200000,
                                "actionIdentifier": "user.login",
                                "actorEmail": "jane@example.com",
                                "actorId": 1001,
                                "actorIpAddress": "203.0.113.10",
                                "actorType": "user",
                                "description": "jane@example.com did user.login",
                                "scopeId": "1234567",
                                "scopeType": "account",
                                "targetId": "42",
                                "targetType": "user",
                            },
                            {
                                "id": "5f0c1a3e-0000-4000-8000-000000000002",
                                "timestamp": 1796119500000,
                                "actionIdentifier": "synthetics_secure_credential.view",
                                "actorEmail": "jane@example.com",
                                "actorId": 1001,
                                "actorIpAddress": "203.0.113.10",
                                "actorType": "user",
                                "description": "jane@example.com did synthetics_secure_credential.view",
                                "scopeId": "1234567",
                                "scopeType": "account",
                                "targetId": "42",
                                "targetType": "secure_credential",
                            },
                        ]
                    }
                }
            }
        }
    })
    run(search_audit_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/graphql" for r in calls)


def test_search_audit_events_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: NewRelic
) -> None:
    product.add_answer(None)
    run(search_audit_events, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
