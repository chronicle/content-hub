from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, Any

import requests
from TIPCommon.base.action import ExecutionState

from buildkite.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((
        200,
        {
            "items": [
                {
                    "uuid": "01a-2",
                    "type": "PipelineUpdatedEvent",
                    "occurred_at": NOW,
                    "actor": {"type": "USER", "name": "Jane Doe"},
                    "subject": {"type": "PIPELINE", "name": "deploy"},
                    "context": {},
                    "data": {},
                },
                {
                    "uuid": "01a-3",
                    "type": "PipelineDeletedEvent",
                    "occurred_at": "2020-01-01T10:00:00.000Z",
                    "actor": {"type": "USER", "name": "Sam Smith"},
                    "subject": {"type": "PIPELINE", "name": "old"},
                    "context": {},
                    "data": {},
                },
            ],
            "links": {
                "next": "https://api.buildkite.com/v2/organizations/test-value/audit_events?per_page=100&after=def"
            },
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
