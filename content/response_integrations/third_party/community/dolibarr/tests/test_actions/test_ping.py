from __future__ import annotations

from typing import TYPE_CHECKING, Any

import requests
from TIPCommon.base.action import ExecutionState

from dolibarr.actions.ping import Ping

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action


def test_ping(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((
        200,
        [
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
        ],
    ))
    assert run(Ping).execution_state == ExecutionState.COMPLETED


def test_ping_wrong_credentials(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((401, {"message": "Unauthorized test-value"}))
    action = run(Ping)
    assert action.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action.error_output_message + action.output_message


def test_ping_unreachable_server(run: Callable[..., Action], answers: list[Any]) -> None:
    answers.append((0, requests.ConnectionError("unreachable")))
    action = run(Ping)
    assert action.execution_state == ExecutionState.FAILED
