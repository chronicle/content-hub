from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, Any

import requests
from TIPCommon.base.action import ExecutionState

from postman.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((
        200,
        {
            "nextCursor": None,
            "trails": [
                {
                    "id": 95427046,
                    "ip": "203.0.113.10",
                    "action": "user.login_sso_success",
                    "timestamp": NOW,
                    "message": "Jane Doe signed in with SSO.",
                    "data": {"actor": {"email": "jane@example.com"}},
                },
                {
                    "id": 95427045,
                    "ip": "203.0.113.10",
                    "action": "user.logout",
                    "timestamp": "2020-01-01T10:00:00.000Z",
                    "message": "Jane Doe signed out.",
                    "data": {"actor": {"email": "jane@example.com"}},
                },
            ],
        },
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
