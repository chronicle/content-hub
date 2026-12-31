from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import CustomerIo

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: CustomerIo) -> None:
    product.add_answer({
        "data": [
            {
                "id": 2,
                "account_id": 1,
                "user_id": 100,
                "service_account_id": 0,
                "action": "created",
                "object_type": "Role",
                "object_id": "7",
                "timestamp": 1796119500,
                "version": 1,
                "ip_addr": "203.0.113.10",
                "changed_from": None,
                "changed_to": None,
                "data": None,
                "meta": None,
                "related_logs": None,
                "userEmail": "jane@example.com",
            }
        ],
        "pagination": {"next_cursor": 0},
        "users": [],
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: CustomerIo
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: CustomerIo
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
