from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import OpenAi

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: OpenAi) -> None:
    product.add_answer({
        "object": "list",
        "data": [
            {
                "id": "audit_log-0",
                "type": "login.failed",
                "effective_at": 1796119100,
                "actor": {
                    "type": "session",
                    "session": {"user": {"id": "user-2", "email": "sam@example.com"}, "ip_address": "203.0.113.11"},
                },
                "login.failed": {"error_code": "e", "error_message": "m"},
            }
        ],
        "first_id": "audit_log-0",
        "last_id": "audit_log-0",
        "has_more": False,
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: OpenAi
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: OpenAi
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
