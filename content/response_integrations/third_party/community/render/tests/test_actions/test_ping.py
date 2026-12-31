from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Render

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Render) -> None:
    product.add_answer([
        {
            "auditLog": {
                "id": "aud-1",
                "timestamp": "2026-12-01T10:00:00Z",
                "event": "LoginEvent",
                "status": "success",
                "actor": {"type": "user", "email": "jane@example.com", "id": "usr-1001"},
                "metadata": {},
            },
            "cursor": "c0",
        },
        {
            "auditLog": {
                "id": "aud-2",
                "timestamp": "2026-12-01T10:05:00Z",
                "event": "StartShellEvent",
                "status": "success",
                "actor": {"type": "user", "email": "jane@example.com", "id": "usr-1001"},
                "metadata": {
                    "service": "srv-123",
                    "instance": "srv-123-abc",
                    "source_ip": "203.0.113.10",
                    "user_agent": "OpenSSH_9.6",
                },
            },
            "cursor": "c1",
        },
    ])
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Render
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Render
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
