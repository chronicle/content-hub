from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_events, search_security_events
from ..core.product import MarketingCloud
from ..core.session import MarketingCloudSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: MarketingCloudSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_security_events_retries_and_reads_all_pages(
    run: Callable[..., None],
    script_session: MarketingCloudSession,
    action_output: MockActionOutput,
    product: MarketingCloud,
) -> None:
    product.add_answer({}, status=429)
    for body in [
        {
            "page": 1,
            "pageSize": 1000,
            "count": 1,
            "items": [
                {
                    "id": 3784335848,
                    "createdDate": "2026-12-01T04:00:00.667",
                    "memberId": 1,
                    "enterpriseId": 1,
                    "employee": {"employeeName": "Jane Doe"},
                    "ipAddress": "203.0.113.10",
                    "eventType": {"id": 1, "name": "Login"},
                    "loginStatus": {"id": 0, "name": "Login Successful"},
                }
            ],
        },
        {"page": 2, "pageSize": 1000, "count": 1, "items": []},
    ]:
        product.add_answer(body)
    run(search_security_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 security events")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/data/v1/audit/securityEvents" for r in requests)


def test_search_security_events_refuses_a_wrong_period(
    run: Callable[..., None], action_output: MockActionOutput
) -> None:
    run(search_security_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED


def test_search_audit_events_retries_and_reads_all_pages(
    run: Callable[..., None],
    script_session: MarketingCloudSession,
    action_output: MockActionOutput,
    product: MarketingCloud,
) -> None:
    product.add_answer({}, status=429)
    for body in [
        {
            "page": 1,
            "pageSize": 1000,
            "count": 1,
            "items": [
                {
                    "id": "a1",
                    "createdDate": "2026-12-01T04:00:00.667",
                    "memberId": 1,
                    "enterpriseId": 1,
                    "employee": {"employeeName": "Jane Doe"},
                    "objectType": {"id": 1, "name": "Data Extension"},
                    "operation": {"id": 2, "name": "Delete"},
                    "object": {"id": "o1", "name": "Customers"},
                }
            ],
        },
        {"page": 2, "pageSize": 1000, "count": 1, "items": []},
    ]:
        product.add_answer(body)
    run(search_audit_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 audit events")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/data/v1/audit/auditEvents" for r in requests)


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
