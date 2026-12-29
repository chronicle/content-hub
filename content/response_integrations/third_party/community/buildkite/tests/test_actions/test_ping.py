from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Buildkite

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Buildkite) -> None:
    product.add_answer({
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
        "links": {"next": "https://api.buildkite.com/v2/organizations/test-value/audit_events?per_page=100&after=def"},
    })
    run(ping)
    assert action_output.results.output_message == "Successfully connected to the Buildkite server!"
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Buildkite
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Buildkite
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
