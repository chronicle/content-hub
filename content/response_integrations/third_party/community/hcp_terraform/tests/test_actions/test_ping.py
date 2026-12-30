from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import HcpTerraform

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: HcpTerraform) -> None:
    product.add_answer({
        "data": [
            {
                "id": "ae66e492",
                "version": "0",
                "type": "Resource",
                "timestamp": NOW,
                "auth": {
                    "accessor_id": "user-2",
                    "description": "sam",
                    "type": "Client",
                    "impersonator_id": None,
                    "organization_id": "org-1",
                },
                "request": {"id": "r2"},
                "resource": {"id": "run-1", "type": "run", "action": "apply", "meta": None},
            }
        ],
        "pagination": {"current_page": 2, "prev_page": 1, "next_page": None, "total_pages": 2, "total_count": 2},
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: HcpTerraform
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: HcpTerraform
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
