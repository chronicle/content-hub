from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import CodeRabbit

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: CodeRabbit) -> None:
    product.add_answer({
        "data": [
            {
                "id": "aud-2",
                "action": "user_role_update",
                "actionLabel": "User role update",
                "resourceType": "user_role",
                "resourceTypeLabel": "User role",
                "resourceSummary": "sam-roe",
                "actor": {"name": "jane-doe", "subtitle": "Admin", "isBot": False, "avatarUrl": None},
                "metadata": {"note": "example"},
                "ipAddress": "203.0.113.10",
                "createdAt": "2026-12-01T10:05:00.000Z",
                "relativeTime": "1d ago",
            }
        ],
        "pagination": {"page": 2, "has_next_page": False},
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: CodeRabbit
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: CodeRabbit
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
