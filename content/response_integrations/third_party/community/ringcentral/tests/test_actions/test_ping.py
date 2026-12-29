from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import RingCentral

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: RingCentral) -> None:
    product.add_answer({
        "records": [
            {
                "id": "9835bead-1",
                "eventTime": "2026-12-01T10:10:00.000Z",
                "initiator": {"name": "Jane Doe", "role": "Super Admin"},
                "actionId": "CHANGE_SECRET_INFO",
                "eventType": "UPDATE",
                "target": {"objectType": "Extension", "name": "Sam Smith"},
                "clientIp": "203.0.113.10",
            }
        ],
        "paging": {"page": 1, "perPage": 200},
    })
    run(ping)
    assert action_output.results.output_message == "Successfully connected to the RingCentral server!"
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: RingCentral
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: RingCentral
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
