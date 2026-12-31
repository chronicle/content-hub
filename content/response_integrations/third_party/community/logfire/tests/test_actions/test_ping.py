from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import PydanticLogfire

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: PydanticLogfire) -> None:
    product.add_answer([
        {
            "id": "5f0c1a3e-0000-4000-8000-000000000001",
            "created_at": "2026-12-01T10:00:00.901406Z",
            "organization_name": "example",
            "project_name": None,
            "user_name": "jane-doe",
            "action": "FAILED_LOGIN",
            "resource_type": None,
            "record_id": None,
            "ip_address": "203.0.113.10",
        },
        {
            "id": "5f0c1a3e-0000-4000-8000-000000000002",
            "created_at": "2026-12-01T10:05:00.901406Z",
            "organization_name": "example",
            "project_name": "shop",
            "user_name": "jane-doe",
            "action": "INSERT",
            "resource_type": "read_tokens",
            "record_id": "tok-1",
            "ip_address": "203.0.113.10",
        },
    ])
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: PydanticLogfire
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: PydanticLogfire
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
