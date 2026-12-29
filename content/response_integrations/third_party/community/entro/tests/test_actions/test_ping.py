from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Entro

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Entro) -> None:
    product.add_answer([
        {"results": None, "date": "2026-12-01T09:00:00.000Z"},
        {
            "results": {"request_id": "dc7b0d91-ad2e-4783-b7bf-a760445a01c6", "secrets": []},
            "date": "2026-12-01T10:00:00.000Z",
        },
        {
            "results": {
                "request_id": "105d6a3d-6468-4fcc-994e-f525011c53cf",
                "secrets": [{"secret_type": "AWS_ACCESS_KEY_ID", "exposed_value": "example", "line_number": 878}],
            },
            "date": "2026-12-01T10:05:00.000Z",
        },
    ])
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Entro
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Entro
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
