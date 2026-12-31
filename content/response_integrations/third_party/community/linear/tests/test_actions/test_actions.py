from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_log
from ..core.product import Linear
from ..core.session import LinearSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: LinearSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_audit_log_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: LinearSession, action_output: MockActionOutput, product: Linear
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": {
            "auditEntries": {
                "nodes": [
                    {
                        "id": "e1",
                        "type": "login",
                        "createdAt": "2026-12-01T10:00:00.000Z",
                        "ip": "203.0.113.10",
                        "countryCode": "FR",
                        "actorId": "u1",
                        "actor": {"name": "Jane Doe", "email": "jane@example.com"},
                        "metadata": {},
                        "requestInformation": {},
                    }
                ],
                "pageInfo": {"hasNextPage": True, "endCursor": "abc"},
            }
        }
    })
    product.add_answer({
        "data": {
            "auditEntries": {
                "nodes": [
                    {
                        "id": "e2",
                        "type": "login",
                        "createdAt": "2026-12-01T09:00:00.000Z",
                        "ip": "203.0.113.11",
                        "countryCode": "US",
                        "actorId": "u2",
                        "actor": {"name": "Sam Lee", "email": "sam@example.com"},
                        "metadata": {},
                        "requestInformation": {},
                    }
                ],
                "pageInfo": {"hasNextPage": False, "endCursor": "def"},
            }
        }
    })
    run(search_audit_log, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit entries")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/graphql" for r in calls)


def test_search_audit_log_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Linear
) -> None:
    product.add_answer(None)
    run(search_audit_log, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_log_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_log, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
