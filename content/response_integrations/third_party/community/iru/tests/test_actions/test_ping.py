from __future__ import annotations

from typing import TYPE_CHECKING, Any

import requests
from TIPCommon.base.action import ExecutionState

from iru.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action


def test_ping(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((
        200,
        {
            "next": None,
            "previous": None,
            "results": [
                {
                    "id": "01JNGZW47KZKPXE1JWCFE4PHDW",
                    "action": "delete",
                    "occurred_at": "2026-12-01T09:00:00.253454Z",
                    "actor_id": "u1",
                    "actor_type": "user",
                    "target_id": "b1",
                    "target_type": "blueprint",
                    "target_component": "",
                    "new_state": {"name": "Retired Blueprint"},
                    "metadata": {},
                }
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
