from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Dolibarr

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Dolibarr) -> None:
    product.add_answer([
        {
            "id": "3",
            "entity": "1",
            "code": "AC_COMPANY_RIB_CREATE",
            "label": "Record created",
            "note_private": "Record created",
            "datec": 1796119260,
            "authorid": "1",
            "socid": "1",
            "elementid": "1",
            "elementtype": "societe_rib",
            "ip": None,
        }
    ])
    run(ping)
    assert action_output.results.output_message == "Successfully connected to the Dolibarr server!"
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Dolibarr
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Dolibarr
) -> None:
    product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
