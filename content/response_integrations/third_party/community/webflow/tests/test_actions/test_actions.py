from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Webflow
from ..core.session import WebflowSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: WebflowSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: WebflowSession, action_output: MockActionOutput, product: Webflow
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "items": [
            {
                "timestamp": "2026-12-01T10:30:06.622Z",
                "eventType": "user_access",
                "eventSubType": "login",
                "actor": {"type": "person", "id": "u1", "email": "jane@example.com"},
                "workspace": {"id": "w1", "slug": "example"},
                "payload": {"method": "sso", "location": "Paris FR", "ipAddress": "203.0.113.10"},
            }
        ],
        "pagination": {"limit": 1, "offset": 0, "total": 2},
    })
    product.add_answer({
        "items": [
            {
                "timestamp": "2026-12-01T10:20:06.622Z",
                "eventType": "workspace_membership",
                "eventSubType": "user_added",
                "actor": {"type": "person", "id": "u1", "email": "jane@example.com"},
                "workspace": {"id": "w1", "slug": "example"},
                "payload": {
                    "targetUser": {"id": "u2", "email": "sam@example.com"},
                    "method": "invite",
                    "roleName": "Designer",
                },
            }
        ],
        "pagination": {"limit": 1, "offset": 1, "total": 2},
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v2/workspaces/test-value/audit_logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Webflow
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
