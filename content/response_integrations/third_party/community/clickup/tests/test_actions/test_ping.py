from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import ClickUp

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: ClickUp) -> None:
    product.add_answer({
        "data": [
            {
                "appName": "auth",
                "auditEventId": "evt-2",
                "eventType": "USER_LOGIN",
                "eventStatus": "failed",
                "startTime": "2026-12-01T10:05:00.000Z",
                "startTimestamp": 1796119500000,
                "endTime": "2026-12-01T10:05:00.000Z",
                "endTimestamp": 1796119500000,
                "traceId": "trace-2",
                "workspaceId": 9001,
                "userId": 182,
                "title": "User Login",
                "eventData": {"note": "example"},
                "errorMessage": "Wrong password",
            }
        ],
        "next_cursor": "",
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: ClickUp
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: ClickUp
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
