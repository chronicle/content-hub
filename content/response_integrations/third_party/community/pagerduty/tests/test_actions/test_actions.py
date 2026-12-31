from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_records
from ..core.product import PagerDuty
from ..core.session import PagerDutySession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: PagerDutySession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_records_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: PagerDutySession, action_output: MockActionOutput, product: PagerDuty
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "records": [
            {
                "id": "PDREC3",
                "self": None,
                "execution_time": "2026-12-01T10:10:00.120Z",
                "execution_context": {"request_id": "req-3", "remote_address": "203.0.113.10"},
                "actors": [
                    {
                        "id": "PUSER1",
                        "type": "user_reference",
                        "summary": "Jane Doe",
                        "self": "https://api.pagerduty.com/users/PUSER1",
                        "html_url": "https://example.pagerduty.com/users/PUSER1",
                    }
                ],
                "method": {"type": "browser", "truncated_token": None, "description": None},
                "root_resource": {
                    "id": "PSVC1",
                    "type": "service_reference",
                    "summary": "Payments",
                    "self": "https://api.pagerduty.com/services/PSVC1",
                    "html_url": "https://example.pagerduty.com/services/PSVC1",
                },
                "action": "delete",
                "details": {
                    "resource": {
                        "id": "PSVC1",
                        "type": "service_reference",
                        "summary": "Payments",
                        "self": "https://api.pagerduty.com/services/PSVC1",
                        "html_url": "https://example.pagerduty.com/services/PSVC1",
                    },
                    "fields": None,
                    "references": None,
                },
            }
        ],
        "next_cursor": "abc",
        "limit": 100,
    })
    product.add_answer({
        "records": [
            {
                "id": "PDREC2",
                "self": None,
                "execution_time": "2026-12-01T10:05:00.450Z",
                "execution_context": {"request_id": "req-2", "remote_address": "203.0.113.10"},
                "actors": [
                    {
                        "id": "PUSER1",
                        "type": "user_reference",
                        "summary": "Jane Doe",
                        "self": "https://api.pagerduty.com/users/PUSER1",
                        "html_url": "https://example.pagerduty.com/users/PUSER1",
                    }
                ],
                "method": {"type": "browser", "truncated_token": None, "description": None},
                "root_resource": {
                    "id": "PUSER2",
                    "type": "user_reference",
                    "summary": "Sam Lee",
                    "self": "https://api.pagerduty.com/users/PUSER2",
                    "html_url": "https://example.pagerduty.com/users/PUSER2",
                },
                "action": "update",
                "details": {
                    "resource": {
                        "id": "PUSER2",
                        "type": "user_reference",
                        "summary": "Sam Lee",
                        "self": "https://api.pagerduty.com/users/PUSER2",
                        "html_url": "https://example.pagerduty.com/users/PUSER2",
                    },
                    "fields": [{"name": "role", "description": None, "value": "admin", "before_value": "user"}],
                    "references": None,
                },
            }
        ],
        "next_cursor": None,
        "limit": 100,
    })
    run(search_audit_records, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit records")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/audit/records" for r in calls)


def test_search_audit_records_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: PagerDuty
) -> None:
    product.add_answer(None)
    run(search_audit_records, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_records_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_records, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
