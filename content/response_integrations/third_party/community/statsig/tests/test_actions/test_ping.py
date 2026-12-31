from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Statsig

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Statsig) -> None:
    product.add_answer({
        "message": "Audit logs read.",
        "data": [
            {
                "id": "evt3",
                "name": "new_checkout",
                "changeLog": "Deleted the gate",
                "actionType": "config_delete",
                "date": "Tue Dec 01 2026",
                "time": "10:10:00 GMT+0000 (Coordinated Universal Time)",
                "updatedBy": "Jane Doe",
                "updatedByUserID": "u-1",
                "modifierEmail": "jane@example.com",
                "changes": {"note": "example"},
                "tags": ["core"],
                "occurredAt": "2026-12-01T10:10:00Z",
            },
            {
                "id": "evt2",
                "name": "Sam Roe",
                "changeLog": "Updated the role",
                "actionType": "user_role_update",
                "date": "Tue Dec 01 2026",
                "time": "10:05:00 GMT+0000 (Coordinated Universal Time)",
                "updatedBy": "Jane Doe",
                "updatedByUserID": "u-1",
                "modifierEmail": "jane@example.com",
                "changes": {"note": "example"},
                "tags": ["core"],
                "occurredAt": "2026-12-01T10:05:00Z",
            },
        ],
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Statsig
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Statsig
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
