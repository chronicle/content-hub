from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Rootly

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Rootly) -> None:
    product.add_answer({
        "data": [
            {
                "id": "2",
                "type": "audits",
                "attributes": {
                    "event": "update",
                    "event_display": "Updated",
                    "created_at": "2026-12-01T10:05:00.000Z",
                    "item_type": "Role",
                    "item_type_display": "Role",
                    "item_id": "item-2",
                    "user_id": 1001,
                    "user_name": "Jane Doe",
                    "user_email": "jane@example.com",
                    "ip_address": "203.0.113.10",
                    "user_agent": "Mozilla/5.0 (X11; Linux x86_64)",
                    "request_id": "req-2",
                    "session_id": "ses-1",
                    "object": {"name": "example"},
                    "object_changes": {"name": [None, "example"]},
                },
            }
        ],
        "meta": {"current_page": 2, "next_page": None},
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Rootly
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Rootly
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
