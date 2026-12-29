from __future__ import annotations

from typing import TYPE_CHECKING, Any

import requests
from TIPCommon.base.action import ExecutionState

from mailrisk.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action


def test_ping(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((
        200,
        {
            "data": [
                {
                    "event_id": 9001,
                    "event": "email_reported",
                    "email_id": 1698,
                    "created_at": "2026-12-01 10:00:00",
                    "email": {
                        "id": 1698,
                        "subject": "Update your payment information",
                        "from_email": "invoice@billing.example.net",
                        "originating_ip": "203.0.113.10",
                        "risk": 3,
                        "category": "phishing",
                    },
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
