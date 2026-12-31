from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Snyk
from ..core.session import SnykSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: SnykSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: SnykSession, action_output: MockActionOutput, product: Snyk
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": {
            "type": "audit_logs",
            "items": [
                {
                    "created": "2026-12-01T10:00:00Z",
                    "event": "org.project.ignore.create",
                    "org_id": "o1",
                    "group_id": "g1",
                    "project_id": "p1",
                    "content": {"user_id": "u1"},
                }
            ],
        },
        "jsonapi": {"version": "1.0"},
        "links": {"next": "/rest/orgs/o1/audit_logs/search?version=2024-10-15&cursor=abc"},
    })
    product.add_answer({
        "data": {
            "type": "audit_logs",
            "items": [
                {
                    "created": "2026-12-01T09:00:00Z",
                    "event": "org.service_account.create",
                    "org_id": "o1",
                    "group_id": "g1",
                    "content": {"user_id": "u1"},
                }
            ],
        },
        "jsonapi": {"version": "1.0"},
        "links": {},
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/rest/orgs/test-value/audit_logs/search" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Snyk
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
