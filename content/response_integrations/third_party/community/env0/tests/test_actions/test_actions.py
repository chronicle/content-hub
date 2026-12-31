from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Env0
from ..core.session import Env0Session

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: Env0Session) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: Env0Session, action_output: MockActionOutput, product: Env0
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "events": [
            {
                "id": "evt-1",
                "organizationId": "org-1",
                "actorId": "auth0|1001",
                "actionName": "User Login",
                "projectId": "prj-1",
                "ipAddress": "203.0.113.10",
                "source": "ui",
                "onBehalfOf": None,
                "entityId": "ent-1",
                "entityType": "USER",
                "timestamp": "2026-12-01T10:00:00.000Z",
                "payload": {},
                "payloadTruncated": False,
                "actor": {"email": "jane@example.com", "user_id": "auth0|1001", "name": "Jane Doe"},
            }
        ],
        "nextPageKey": "abc",
    })
    product.add_answer({
        "events": [
            {
                "id": "evt-2",
                "organizationId": "org-1",
                "actorId": "auth0|1001",
                "actionName": "Create API Key",
                "projectId": "prj-1",
                "ipAddress": "203.0.113.10",
                "source": "ui",
                "onBehalfOf": None,
                "entityId": "ent-2",
                "entityType": "API_KEY",
                "timestamp": "2026-12-01T10:05:00.000Z",
                "payload": {"name": "ci"},
                "payloadTruncated": False,
                "actor": {"email": "jane@example.com", "user_id": "auth0|1001", "name": "Jane Doe"},
            }
        ],
        "nextPageKey": None,
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/audit/events" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Env0
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
