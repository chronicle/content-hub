from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Linear

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Linear) -> None:
    product.add_answer({
        "data": {
            "auditEntries": {
                "nodes": [
                    {
                        "id": "e2",
                        "type": "login",
                        "createdAt": "2026-12-01T09:00:00.000Z",
                        "ip": "203.0.113.11",
                        "countryCode": "US",
                        "actorId": "u2",
                        "actor": {"name": "Sam Lee", "email": "sam@example.com"},
                        "metadata": {},
                        "requestInformation": {},
                    }
                ],
                "pageInfo": {"hasNextPage": False, "endCursor": "def"},
            }
        }
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Linear
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Linear
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
