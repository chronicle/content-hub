from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Make

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Make) -> None:
    product.add_answer({
        "auditLogs": [
            {
                "uuid": "3f2b8c1e",
                "createdAt": "2026-12-01T10:00:02Z",
                "triggeredAt": "2026-12-01T10:00:00Z",
                "organizationId": 12345,
                "organization": {"id": 12345, "name": "Example"},
                "eventName": "key_created",
                "team": {"id": 678, "name": "Marketing"},
                "actor": {"id": 42, "name": "Jane Doe", "email": "jane@example.com"},
                "targetId": "987",
                "imtId": "1796119200000_abc",
            }
        ],
        "pg": {"sortBy": "triggeredAt", "sortDir": "desc", "limit": 1000},
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Make
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Make
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
