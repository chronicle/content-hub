from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Env0

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Env0) -> None:
    product.add_answer({
        "events": [
            {
                "id": "evt-2",
                "organizationId": "org-1",
                "actorId": "auth0|1001",
                "actionName": "Create API Key",
                "projectId": "prj-1",
                "ipAddress": "203.0.113.10",
                "source": "ui",
                "onBehalfOf": None,
                "entityId": "ent-2",
                "entityType": "API_KEY",
                "timestamp": "2026-12-01T10:05:00.000Z",
                "payload": {"name": "ci"},
                "payloadTruncated": False,
                "actor": {"email": "jane@example.com", "user_id": "auth0|1001", "name": "Jane Doe"},
            }
        ],
        "nextPageKey": None,
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Env0
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Env0
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
