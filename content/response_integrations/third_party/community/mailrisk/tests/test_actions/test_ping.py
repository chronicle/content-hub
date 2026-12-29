from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import MailRisk

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: MailRisk) -> None:
    product.add_answer({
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
    })
    run(ping)
    assert action_output.results.output_message == "Successfully connected to the MailRisk server!"
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: MailRisk
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: MailRisk
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
