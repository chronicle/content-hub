from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import PulumiCloud
from ..core.session import PulumiCloudSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: PulumiCloudSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: PulumiCloudSession, action_output: MockActionOutput, product: PulumiCloud
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "continuationToken": "1796119100",
        "auditLogEvents": [
            {
                "timestamp": 1796119200,
                "sourceIP": "203.0.113.10",
                "event": "member-added",
                "description": "A member was added to an organization.",
                "user": {"name": "Jane Doe", "githubLogin": "jane"},
                "reqOrgAdmin": True,
            }
        ],
    })
    product.add_answer({
        "auditLogEvents": [
            {
                "timestamp": 1796119100,
                "sourceIP": "203.0.113.10",
                "event": "stack-deleted",
                "description": "Deleted the stack prod.",
                "user": {"name": "Jane Doe", "githubLogin": "jane"},
            }
        ]
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit log events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/api/orgs/test-value/auditlogs/v2" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: PulumiCloud
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
