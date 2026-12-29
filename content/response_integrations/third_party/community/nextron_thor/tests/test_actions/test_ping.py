from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import NextronThor

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: NextronThor) -> None:
    product.add_answer({
        "data": [
            {
                "id": "9bd91102-398c-4a19-986a-e664411d5ba1",
                "campaign_id": "2b054111-bad7-4bac-a14e-8fa8a88f1111",
                "last_launcher_update": 1796119200,
                "status": "successful",
                "hostname": "host1.example.com",
                "os": "linux",
                "os_version": "Ubuntu 22.04.5 LTS",
                "log_levels": {"alerts": 2, "warnings": 1, "notices": 47, "infos": 708, "errors": 0},
                "runtime": 592,
                "thor_version": "10.7.24",
            }
        ]
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: NextronThor
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: NextronThor
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
