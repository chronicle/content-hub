from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import NetBird

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: NetBird) -> None:
    product.add_answer([
        {
            "id": "10",
            "timestamp": NOW,
            "activity": "Policy created",
            "activity_code": "policy.add",
            "initiator_id": "u1",
            "initiator_name": "Jane Doe",
            "initiator_email": "jane@example.com",
            "target_id": "p1",
            "meta": {"name": "Admins to servers"},
        },
        {
            "id": "9",
            "timestamp": "2020-01-01T10:00:00.473542Z",
            "activity": "User deleted",
            "activity_code": "user.delete",
            "initiator_id": "u1",
            "initiator_name": "Jane Doe",
            "initiator_email": "jane@example.com",
            "target_id": "u2",
            "meta": {},
        },
    ])
    run(ping)
    assert action_output.results.output_message == "Successfully connected to the NetBird server!"
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: NetBird
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: NetBird
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
