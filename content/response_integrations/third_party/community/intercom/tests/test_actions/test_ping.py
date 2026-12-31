from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Intercom

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Intercom) -> None:
    product.add_answer({
        "type": "activity_log.list",
        "pages": {"type": "pages", "page": 2, "per_page": 250, "total_pages": 2},
        "activity_logs": [
            {
                "id": "b12d89d1-922f-4bec-b532-247bb581fd12",
                "performed_by": {"type": "admin", "id": "991267247", "email": "jane@example.com", "ip": "203.0.113.10"},
                "metadata": {"before": "Before", "after": "After"},
                "created_at": 1796119500,
                "activity_type": "app_name_change",
                "activity_description": "Jane Doe changed the name of the workspace.",
            }
        ],
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Intercom
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Intercom
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
