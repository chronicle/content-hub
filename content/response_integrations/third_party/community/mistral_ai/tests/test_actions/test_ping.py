from __future__ import annotations

from typing import TYPE_CHECKING, Any

import requests
from TIPCommon.base.action import ExecutionState

from mistral_ai.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action


def test_ping(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((
        200,
        [{"created_at": "2026-12-01T10:00:00Z", "log_id": 1, "event_type": "api_key.created", "actor_type": "HUMAN"}],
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
