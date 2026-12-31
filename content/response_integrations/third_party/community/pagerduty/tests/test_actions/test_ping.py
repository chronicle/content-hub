from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import PagerDuty

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: PagerDuty) -> None:
    product.add_answer({
        "records": [
            {
                "id": "PDREC2",
                "self": None,
                "execution_time": "2026-12-01T10:05:00.450Z",
                "execution_context": {"request_id": "req-2", "remote_address": "203.0.113.10"},
                "actors": [
                    {
                        "id": "PUSER1",
                        "type": "user_reference",
                        "summary": "Jane Doe",
                        "self": "https://api.pagerduty.com/users/PUSER1",
                        "html_url": "https://example.pagerduty.com/users/PUSER1",
                    }
                ],
                "method": {"type": "browser", "truncated_token": None, "description": None},
                "root_resource": {
                    "id": "PUSER2",
                    "type": "user_reference",
                    "summary": "Sam Lee",
                    "self": "https://api.pagerduty.com/users/PUSER2",
                    "html_url": "https://example.pagerduty.com/users/PUSER2",
                },
                "action": "update",
                "details": {
                    "resource": {
                        "id": "PUSER2",
                        "type": "user_reference",
                        "summary": "Sam Lee",
                        "self": "https://api.pagerduty.com/users/PUSER2",
                        "html_url": "https://example.pagerduty.com/users/PUSER2",
                    },
                    "fields": [{"name": "role", "description": None, "value": "admin", "before_value": "user"}],
                    "references": None,
                },
            }
        ],
        "next_cursor": None,
        "limit": 100,
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: PagerDuty
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: PagerDuty
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
