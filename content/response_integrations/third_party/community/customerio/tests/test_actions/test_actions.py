from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import CustomerIo
from ..core.session import CustomerIoSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: CustomerIoSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: CustomerIoSession, action_output: MockActionOutput, product: CustomerIo
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": [
            {
                "id": 1,
                "account_id": 1,
                "user_id": 100,
                "service_account_id": 0,
                "action": "created",
                "object_type": "FailedLogin",
                "object_id": "100",
                "timestamp": 1796119200,
                "version": 1,
                "ip_addr": "203.0.113.10",
                "changed_from": None,
                "changed_to": None,
                "data": {"reason": "invalid_password"},
                "meta": None,
                "related_logs": None,
                "userEmail": "jane@example.com",
            }
        ],
        "pagination": {"next_cursor": 5},
        "users": [],
    })
    product.add_answer({
        "data": [
            {
                "id": 2,
                "account_id": 1,
                "user_id": 100,
                "service_account_id": 0,
                "action": "created",
                "object_type": "Role",
                "object_id": "7",
                "timestamp": 1796119500,
                "version": 1,
                "ip_addr": "203.0.113.10",
                "changed_from": None,
                "changed_to": None,
                "data": None,
                "meta": None,
                "related_logs": None,
                "userEmail": "jane@example.com",
            }
        ],
        "pagination": {"next_cursor": 0},
        "users": [],
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v1/account/audit_logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: CustomerIo
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
