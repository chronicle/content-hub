from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import ClickHouseCloud

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: ClickHouseCloud) -> None:
    product.add_answer({
        "status": 200,
        "result": [
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000001",
                "createdAt": "2026-12-01T10:00:00Z",
                "type": "user_login_failed",
                "actorType": "user",
                "actorId": "u-1",
                "actorDetails": "jane@example.com",
                "actorIpAddress": "203.0.113.10",
                "organizationId": "7a1c1a3e-0000-4000-8000-000000000001",
                "userAgent": "Mozilla/5.0 (X11; Linux x86_64)",
            },
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000002",
                "createdAt": "2026-12-01T10:05:00Z",
                "type": "openapi_key_update",
                "actorType": "user",
                "actorId": "u-1",
                "actorDetails": "jane@example.com",
                "actorIpAddress": "203.0.113.10",
                "organizationId": "7a1c1a3e-0000-4000-8000-000000000001",
                "userAgent": "Mozilla/5.0 (X11; Linux x86_64)",
                "targetKeyId": "key-1",
                "keyUpdateType": "created",
            },
        ],
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: ClickHouseCloud
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: ClickHouseCloud
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
