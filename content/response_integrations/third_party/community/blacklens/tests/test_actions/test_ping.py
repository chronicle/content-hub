from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Blacklens

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Blacklens) -> None:
    product.add_answer({
        "results": [
            {
                "id": "7ea10c5d-559a-4c55-8608-2e060956de69",
                "created_date": "2026-12-01T10:00:00.194393Z",
                "updated_date": None,
                "name": "Leaked Account Detected",
                "type": "LeakedAccountDiscovered",
                "severity": "medium",
                "status": "new",
                "analysis": "ongoing",
                "category": "darknet",
            }
        ],
        "pagination": {"page": 2, "next": None},
    })
    run(ping)
    assert action_output.results.output_message == "Successfully connected to the Blacklens server!"
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Blacklens
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Blacklens
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
