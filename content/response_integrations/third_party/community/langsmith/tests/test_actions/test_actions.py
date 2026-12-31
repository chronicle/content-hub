from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import LangSmith
from ..core.session import LangSmithSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: LangSmithSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: LangSmithSession, action_output: MockActionOutput, product: LangSmith
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "items": [
            {
                "class_uid": 6003,
                "class_name": "API Activity",
                "category_uid": 6,
                "category_name": "Application Activity",
                "severity_id": 99,
                "type_uid": 600301,
                "activity_id": 1,
                "activity_name": "Create",
                "status_id": 2,
                "status": "Failure",
                "time": 1796119800000,
                "metadata": {"uid": "5f0c1a3e-0000-4000-8000-000000000003"},
                "api": {"operation": "delete_dataset"},
                "http_request": {"http_method": "POST"},
                "http_response": {"code": 403},
                "actor": {"user": {"uid": "u-1", "credential_uid": None}},
                "src_endpoint": {"ip": "203.0.113.10", "port": 443, "intermediate_ips": []},
                "resources": [{"uid": "res-1"}],
                "unmapped": {"note": "example"},
            }
        ],
        "next_cursor": "abc",
    })
    product.add_answer({
        "items": [
            {
                "class_uid": 6003,
                "class_name": "API Activity",
                "category_uid": 6,
                "category_name": "Application Activity",
                "severity_id": 99,
                "type_uid": 600301,
                "activity_id": 1,
                "activity_name": "Create",
                "status_id": 1,
                "status": "Success",
                "time": 1796119500000,
                "metadata": {"uid": "5f0c1a3e-0000-4000-8000-000000000002"},
                "api": {"operation": "update_sso_settings"},
                "http_request": {"http_method": "POST"},
                "http_response": {"code": 200},
                "actor": {"user": {"uid": "u-1", "credential_uid": None}},
                "src_endpoint": {"ip": "203.0.113.10", "port": 443, "intermediate_ips": []},
                "resources": [{"uid": "res-1"}],
                "unmapped": {"note": "example"},
            }
        ],
        "next_cursor": None,
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/api/v1/audit-logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: LangSmith
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
