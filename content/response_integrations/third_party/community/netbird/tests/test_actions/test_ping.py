from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, Any

import requests
from TIPCommon.base.action import ExecutionState

from netbird.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((
        200,
        [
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
        ],
    ))
    assert run(Ping).execution_state == ExecutionState.COMPLETED


def test_ping_wrong_credentials(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((401, {"message": "Unauthorized test-value"}))
    action = run(Ping)
    assert action.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action.error_output_message + action.output_message


def test_ping_unreachable_server(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((0, requests.ConnectionError("unreachable")))
    action = run(Ping)
    assert action.execution_state == ExecutionState.FAILED
