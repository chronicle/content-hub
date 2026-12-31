from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Miro

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Miro) -> None:
    product.add_answer({
        "type": "cursor-list",
        "limit": 100,
        "size": 1,
        "cursor": None,
        "data": [
            {
                "id": "2026-12-01T10:02:00.840687Z#3458764513820034182-DDB",
                "context": {
                    "ip": "198.51.100.20",
                    "team": {"id": "3074457345618265000", "name": "Design"},
                    "organization": {"id": "3074457345618264000", "name": "Example"},
                },
                "object": {"id": "3074457345618262000", "name": "Sam Lee"},
                "createdAt": "2026-12-01T10:02:00.840Z",
                "details": {"authType": "PASSWORD"},
                "createdBy": {
                    "type": "user",
                    "id": "3074457345618261000",
                    "name": "Sam Lee",
                    "email": "sam@example.com",
                },
                "event": "sign_in_failed",
                "category": "authentication",
            }
        ],
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Miro
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Miro
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
