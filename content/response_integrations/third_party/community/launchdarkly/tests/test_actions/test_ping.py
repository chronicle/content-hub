from __future__ import annotations

from typing import TYPE_CHECKING

from TIPCommon.base.action import ExecutionState

from launchdarkly.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping(run: Callable, answers: list) -> None:
    answers.append((
        200,
        {
            "items": [{"_id": "a2", "date": 1796119100000, "kind": "token", "title": "Sam created the access token"}],
            "_links": {},
        },
    ))
    assert run(Ping).execution_state == ExecutionState.COMPLETED


def test_ping_wrong_credentials(run: Callable, answers: list) -> None:
    answers.append((401, {"message": "Unauthorized"}))
    action = run(Ping)
    assert action.execution_state == ExecutionState.FAILED
    assert "test-value" not in action.error_output_message + action.output_message
