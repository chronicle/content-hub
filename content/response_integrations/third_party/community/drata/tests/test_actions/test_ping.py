from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Drata

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Drata) -> None:
    product.add_answer({
        "data": [
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000002",
                "type": "USER_ROLE_CREATED",
                "category": "PERSONNEL",
                "source": "APP",
                "description": "Jane Doe gave the role Admin to Sam Roe",
                "status": None,
                "createdAt": "2026-12-01T10:05:00.000Z",
                "userId": 1001,
                "connectionId": None,
                "user": {"id": 1001, "email": "jane@example.com", "firstName": "Jane", "lastName": "Doe"},
                "metadata": {"note": "example"},
            }
        ],
        "pagination": {"cursor": None},
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Drata
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Drata
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
