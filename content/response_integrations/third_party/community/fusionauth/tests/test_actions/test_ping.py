from __future__ import annotations

from typing import TYPE_CHECKING

from TIPCommon.base.action import ExecutionState

from fusionauth.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping(run: Callable, answers: list) -> None:
    answers.append((
        200,
        {"logins": [{"instant": 1796119200000, "loginId": "jane@example.com", "ipAddress": "203.0.113.10"}]},
    ))
    assert run(Ping).execution_state == ExecutionState.COMPLETED


def test_ping_wrong_credentials(run: Callable, answers: list) -> None:
    answers.append((401, {"message": "Unauthorized"}))
    action = run(Ping)
    assert action.execution_state == ExecutionState.FAILED
    assert "test-value" not in action.error_output_message + action.output_message
