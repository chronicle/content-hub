from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Airtable

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Airtable) -> None:
    product.add_answer({
        "events": [
            {
                "id": "01FYFFDE39BDDBC0HWK51R2GPF",
                "timestamp": "2026-12-01T10:05:00.000Z",
                "action": "addBaseInviteLink",
                "actor": {
                    "type": "user",
                    "user": {"id": "usrL2PNC5o3H4lBEi", "email": "jane@example.com", "name": "Jane Doe"},
                },
                "modelId": "appLkNDICXNqxSDhG",
                "modelType": "base",
                "payload": {"inviteId": "invJiqaXmPqq6Ec87"},
                "payloadVersion": "1.0",
                "context": {
                    "actionId": "actxr1mLqZz1T35FA2",
                    "baseId": "appLkNDICXNqxSDhG",
                    "enterpriseAccountId": "entUBq2RGdihxl3vU",
                    "workspaceId": "wspmhESAta6clCCwF",
                },
                "origin": {
                    "ipAddress": "203.0.113.10",
                    "userAgent": "Mozilla/5.0",
                    "sessionId": "sesE3ulSADiRNhqAv",
                    "source": "client",
                },
            }
        ],
        "pagination": {"next": None, "previous": "x"},
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Airtable
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Airtable
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
