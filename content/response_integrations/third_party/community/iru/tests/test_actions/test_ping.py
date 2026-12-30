from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Iru

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Iru) -> None:
    product.add_answer({
        "next": None,
        "previous": None,
        "results": [
            {
                "id": "01JNGZW47KZKPXE1JWCFE4PHDW",
                "action": "delete",
                "occurred_at": "2026-12-01T09:00:00.253454Z",
                "actor_id": "u1",
                "actor_type": "user",
                "target_id": "b1",
                "target_type": "blueprint",
                "target_component": "",
                "new_state": {"name": "Retired Blueprint"},
                "metadata": {},
            }
        ],
    })
    run(ping)
    assert action_output.results.output_message == "Successfully connected to the Iru server!"
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Iru
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Iru
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
