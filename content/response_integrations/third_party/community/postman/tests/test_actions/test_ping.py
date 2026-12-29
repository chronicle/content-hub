from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Postman

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Postman) -> None:
    product.add_answer({
        "nextCursor": None,
        "trails": [
            {
                "id": 95427046,
                "ip": "203.0.113.10",
                "action": "user.login_sso_success",
                "timestamp": NOW,
                "message": "Jane Doe signed in with SSO.",
                "data": {"actor": {"email": "jane@example.com"}},
            },
            {
                "id": 95427045,
                "ip": "203.0.113.10",
                "action": "user.logout",
                "timestamp": "2020-01-01T10:00:00.000Z",
                "message": "Jane Doe signed out.",
                "data": {"actor": {"email": "jane@example.com"}},
            },
        ],
    })
    run(ping)
    assert action_output.results.output_message == "Successfully connected to the Postman server!"
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Postman
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Postman
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
