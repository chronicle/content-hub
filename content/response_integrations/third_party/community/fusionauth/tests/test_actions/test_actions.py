from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_log, search_login_records
from ..core.product import FusionAuth
from ..core.session import FusionAuthSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: FusionAuthSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_login_records_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: FusionAuthSession, action_output: MockActionOutput, product: FusionAuth
) -> None:
    product.add_answer({}, status=429)
    for body in [{"logins": [{"instant": 1796119200000, "loginId": "jane@example.com", "ipAddress": "203.0.113.10"}]}]:
        product.add_answer(body)
    run(search_login_records, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 login records")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/api/system/login-record/search" for r in requests)


def test_search_login_records_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_login_records, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED


def test_search_audit_log_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: FusionAuthSession, action_output: MockActionOutput, product: FusionAuth
) -> None:
    product.add_answer({}, status=429)
    for body in [
        {
            "auditLogs": [
                {
                    "id": 11,
                    "insertInstant": 1796119200000,
                    "insertUser": "admin@example.com",
                    "message": "Created the API key",
                }
            ]
        }
    ]:
        product.add_answer(body)
    run(search_audit_log, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 audit log entries")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/api/system/audit-log/search" for r in requests)


def test_search_audit_log_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_log, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
