from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Scaleway

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Scaleway) -> None:
    product.add_answer({
        "events": [
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000002",
                "recorded_at": "2026-12-01T10:05:00.123456Z",
                "locality": "fr-par",
                "principal": {"id": "6170692e-7363-616c-6577-61792e636f6d"},
                "organization_id": "0aa9e8c4-1111-4a5b-8c6d-000000000001",
                "project_id": "0aa9e8c4-1111-4a5b-8c6d-000000000001",
                "source_ip": "203.0.113.10",
                "user_agent": "scaleway-cli/2.34.0",
                "product_name": "iam",
                "service_name": "scaleway.iam.v1alpha1.Api",
                "method_name": "UpdateUser",
                "resources": [{"id": "u-1", "type": "iam_user", "name": "sam"}],
                "request_id": "7a1c1a3e-0000-4000-8000-000000000002",
                "request_body": {"description": "example"},
                "status_code": 200,
            }
        ],
        "next_page_token": None,
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Scaleway
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Scaleway
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
