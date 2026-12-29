from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Dropbox

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Dropbox) -> None:
    product.add_answer({
        "events": [
            {
                "timestamp": "2026-12-01T10:05:00Z",
                "event_category": {".tag": "sharing"},
                "actor": {".tag": "user", "user": {".tag": "team_member", "email": "jane@example.com"}},
                "event_type": {".tag": "shared_link_create", "description": "Created a shared link"},
            }
        ],
        "cursor": "c3",
        "has_more": False,
    })
    run(ping)
    assert action_output.results.output_message == "Successfully connected to the Dropbox Business server!"
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Dropbox
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Dropbox
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
