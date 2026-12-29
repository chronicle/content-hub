from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Authentik

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Authentik) -> None:
    product.add_answer({
        "pagination": {"next": 0, "previous": 1, "count": 3, "current": 2, "total_pages": 2},
        "results": [
            {
                "pk": "e2",
                "user": {"pk": 1, "username": "jane"},
                "action": "login",
                "app": "authentik.events.signals",
                "context": {},
                "client_ip": "203.0.113.10",
                "created": NOW,
            },
            {
                "pk": "e3",
                "user": {"pk": 1, "username": "jane"},
                "action": "logout",
                "app": "authentik.events.signals",
                "context": {},
                "client_ip": "203.0.113.10",
                "created": "2020-01-01T10:00:00.000000Z",
            },
        ],
    })
    run(ping)
    assert action_output.results.output_message == "Successfully connected to the authentik server!"
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Authentik
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Authentik
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
