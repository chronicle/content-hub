from __future__ import annotations

from typing import TYPE_CHECKING, Any

import requests
from TIPCommon.base.action import ExecutionState

from salesforce_marketing_cloud.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action


def test_ping(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((
        200,
        {
            "page": 1,
            "pageSize": 1000,
            "count": 1,
            "items": [
                {
                    "id": 3784335848,
                    "createdDate": "2026-12-01T04:00:00.667",
                    "memberId": 1,
                    "enterpriseId": 1,
                    "employee": {"employeeName": "Jane Doe"},
                    "ipAddress": "203.0.113.10",
                    "eventType": {"id": 1, "name": "Login"},
                    "loginStatus": {"id": 0, "name": "Login Successful"},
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
