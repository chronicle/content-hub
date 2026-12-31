from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import BrowserStack

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: BrowserStack) -> None:
    product.add_answer({
        "log_entries": [
            {
                "event_id": "25efb0b3-b103-4078-870b-000000000001",
                "date": NOW,
                "actor": {"name": "Jane Doe", "email": "jane@example.com", "role": "Owner", "team": "Example Corp"},
                "activity": {
                    "category": "accounts",
                    "activity_name": "failed_to_sign_in",
                    "detail": "Failed to sign in",
                },
                "location": "203.0.113.10",
            },
            {
                "event_id": "25efb0b3-b103-4078-870b-000000000002",
                "date": NOW,
                "actor": {"name": "Jane Doe", "email": "jane@example.com", "role": "Owner", "team": "Example Corp"},
                "activity": {
                    "category": "user_management",
                    "activity_name": "changed_role",
                    "detail": "Changed the role of sam@example.com",
                },
                "location": "203.0.113.10",
            },
        ]
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: BrowserStack
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: BrowserStack
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
