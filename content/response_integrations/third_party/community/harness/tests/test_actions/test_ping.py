from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Harness

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Harness) -> None:
    product.add_answer({
        "status": "SUCCESS",
        "data": {
            "totalPages": 2,
            "pageIndex": 1,
            "content": [
                {
                    "auditId": "a2",
                    "insertId": "i2",
                    "resourceScope": {
                        "accountIdentifier": "test-account",
                        "orgIdentifier": "default",
                        "projectIdentifier": "payments",
                    },
                    "httpRequestInfo": {"requestMethod": "POST"},
                    "requestMetadata": {"clientIP": "203.0.113.10"},
                    "timestamp": 1796119500000,
                    "authenticationInfo": {
                        "principal": {"type": "USER", "identifier": "u1"},
                        "labels": {"userId": "u1", "username": "Jane Doe"},
                    },
                    "module": "CORE",
                    "resource": {"type": "ROLE_ASSIGNMENT", "identifier": "ra1", "labels": {"resourceName": "ra1"}},
                    "action": "ROLE_ASSIGNMENT_CREATED",
                }
            ],
        },
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Harness
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Harness
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
