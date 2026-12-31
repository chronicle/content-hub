from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Infisical

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Infisical) -> None:
    product.add_answer({
        "auditLogs": [
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000003",
                "ipAddress": "203.0.113.10",
                "userAgent": "Mozilla/5.0 (X11; Linux x86_64)",
                "userAgentType": "web",
                "expiresAt": "2027-12-01T10:00:00.000Z",
                "createdAt": "2026-12-01T10:10:00.000Z",
                "updatedAt": "2026-12-01T10:10:00.000Z",
                "orgId": "7a1c1a3e-0000-4000-8000-000000000001",
                "projectId": "7a1c1a3e-0000-4000-8000-000000000002",
                "projectName": "payments",
                "event": {"type": "delete-identity", "class": "management", "metadata": {"identityId": "id-9"}},
                "actor": {
                    "type": "user",
                    "metadata": {"email": "jane@example.com", "userId": "u-1", "username": "jane@example.com"},
                },
            },
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000002",
                "ipAddress": "203.0.113.10",
                "userAgent": "Mozilla/5.0 (X11; Linux x86_64)",
                "userAgentType": "web",
                "expiresAt": "2027-12-01T10:00:00.000Z",
                "createdAt": "2026-12-01T10:05:00.000Z",
                "updatedAt": "2026-12-01T10:05:00.000Z",
                "orgId": "7a1c1a3e-0000-4000-8000-000000000001",
                "projectId": "7a1c1a3e-0000-4000-8000-000000000002",
                "projectName": "payments",
                "event": {
                    "type": "get-secret",
                    "class": "data-access",
                    "metadata": {
                        "environment": "prod",
                        "secretPath": "/db",
                        "secretKey": "DB_HOST",
                        "secretVersion": 3,
                    },
                },
                "actor": {
                    "type": "user",
                    "metadata": {"email": "jane@example.com", "userId": "u-1", "username": "jane@example.com"},
                },
            },
        ]
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Infisical
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Infisical
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
