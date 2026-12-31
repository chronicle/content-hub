from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import NewRelic

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: NewRelic) -> None:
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
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: NewRelic
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: NewRelic
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
