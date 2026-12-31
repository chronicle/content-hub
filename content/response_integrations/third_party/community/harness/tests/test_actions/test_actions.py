from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_trail
from ..core.product import Harness
from ..core.session import HarnessSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: HarnessSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_audit_trail_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: HarnessSession, action_output: MockActionOutput, product: Harness
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "status": "SUCCESS",
        "data": {
            "totalPages": 2,
            "pageIndex": 0,
            "content": [
                {
                    "auditId": "a3",
                    "insertId": "i3",
                    "resourceScope": {
                        "accountIdentifier": "test-account",
                        "orgIdentifier": "default",
                        "projectIdentifier": "payments",
                    },
                    "httpRequestInfo": {"requestMethod": "POST"},
                    "requestMetadata": {"clientIP": "203.0.113.10"},
                    "timestamp": 1796119620000,
                    "authenticationInfo": {
                        "principal": {"type": "USER", "identifier": "u1"},
                        "labels": {"userId": "u1", "username": "Jane Doe"},
                    },
                    "module": "CORE",
                    "resource": {"type": "CONNECTOR", "identifier": "old_aws", "labels": {"resourceName": "old_aws"}},
                    "action": "DELETE",
                }
            ],
        },
    })
    product.add_answer({
        "status": "SUCCESS",
        "data": {
            "totalPages": 2,
            "pageIndex": 1,
            "content": [
                {
                    "auditId": "a2",
                    "insertId": "i2",
                    "resourceScope": {
                        "accountIdentifier": "test-account",
                        "orgIdentifier": "default",
                        "projectIdentifier": "payments",
                    },
                    "httpRequestInfo": {"requestMethod": "POST"},
                    "requestMetadata": {"clientIP": "203.0.113.10"},
                    "timestamp": 1796119500000,
                    "authenticationInfo": {
                        "principal": {"type": "USER", "identifier": "u1"},
                        "labels": {"userId": "u1", "username": "Jane Doe"},
                    },
                    "module": "CORE",
                    "resource": {"type": "ROLE_ASSIGNMENT", "identifier": "ra1", "labels": {"resourceName": "ra1"}},
                    "action": "ROLE_ASSIGNMENT_CREATED",
                }
            ],
        },
    })
    run(search_audit_trail, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/audit/api/audits/list" for r in calls)


def test_search_audit_trail_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Harness
) -> None:
    product.add_answer(None)
    run(search_audit_trail, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_trail_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_trail, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
