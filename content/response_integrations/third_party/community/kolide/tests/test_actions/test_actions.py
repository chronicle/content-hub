from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Kolide
from ..core.session import KolideSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: KolideSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: KolideSession, action_output: MockActionOutput, product: Kolide
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": [
            {
                "id": "1",
                "timestamp": "2026-12-01T10:00:00.000Z",
                "actor_name": "Jane Doe",
                "description": "Jane Doe exempted a device from a check",
                "actor_info": {"name": "Jane Doe", "email": "jane@example.com", "type": "AdminUser"},
            }
        ],
        "pagination": {"next": "x", "next_cursor": "abc", "count": 2},
    })
    product.add_answer({
        "data": [
            {
                "id": "2",
                "timestamp": "2026-12-01T10:05:00.000Z",
                "actor_name": "Sam Lee",
                "description": "Sam Lee registered a device",
                "actor_info": {"name": "Sam Lee", "email": "sam@example.com", "type": "Person"},
            }
        ],
        "pagination": {"next": "", "next_cursor": "", "count": 2},
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/audit_logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Kolide
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
