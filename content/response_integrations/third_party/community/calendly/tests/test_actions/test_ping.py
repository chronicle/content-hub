from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Calendly

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Calendly) -> None:
    product.add_answer({
        "collection": [
            {
                "occurred_at": "2026-12-01T09:00:00.678Z",
                "uri": "https://api.calendly.com/activity_log_entries/A2",
                "namespace": "User",
                "action": "Add",
                "fully_qualified_name": "User.Add",
                "actor": {
                    "uri": "https://api.calendly.com/users/U1",
                    "type": "User",
                    "display_name": "Jane Doe",
                    "alternative_identifier": "jane@example.com",
                },
                "details": {},
                "organization": "https://api.calendly.com/organizations/O1",
            }
        ],
        "pagination": {"count": 1, "next_page_token": None},
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Calendly
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Calendly
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
