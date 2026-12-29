from __future__ import annotations

from typing import TYPE_CHECKING, Any

import requests
from TIPCommon.base.action import ExecutionState

from pulumi_cloud.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action


def test_ping(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((
        200,
        {
            "auditLogEvents": [
                {
                    "timestamp": 1796119100,
                    "sourceIP": "203.0.113.10",
                    "event": "stack-deleted",
                    "description": "Deleted the stack prod.",
                    "user": {"name": "Jane Doe", "githubLogin": "jane"},
                }
            ]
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
