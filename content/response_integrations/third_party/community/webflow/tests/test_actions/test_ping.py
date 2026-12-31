from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Webflow

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Webflow) -> None:
    product.add_answer({
        "items": [
            {
                "timestamp": "2026-12-01T10:20:06.622Z",
                "eventType": "workspace_membership",
                "eventSubType": "user_added",
                "actor": {"type": "person", "id": "u1", "email": "jane@example.com"},
                "workspace": {"id": "w1", "slug": "example"},
                "payload": {
                    "targetUser": {"id": "u2", "email": "sam@example.com"},
                    "method": "invite",
                    "roleName": "Designer",
                },
            }
        ],
        "pagination": {"limit": 1, "offset": 1, "total": 2},
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Webflow
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Webflow
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
