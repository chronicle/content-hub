from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, Any

import requests
from TIPCommon.base.action import ExecutionState

from doppler.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((
        200,
        {
            "page": 2,
            "logs": [
                {
                    "id": "ZbDEAEqJEQI9kbTuFLIBHE0K",
                    "text": "Created project backend",
                    "created_at": NOW,
                    "enclave_project": "backend",
                    "user": {"email": "jane@example.com", "name": "Jane Doe"},
                },
                {
                    "id": "ZbDEAEqJEQI9kbTuFLIBHE0L",
                    "text": "Invited a user",
                    "created_at": "2020-01-01T10:00:00.000Z",
                    "user": {"email": "sam@example.com", "name": "Sam Smith"},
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
