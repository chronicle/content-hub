from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Miro
from ..core.session import MiroSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: MiroSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: MiroSession, action_output: MockActionOutput, product: Miro
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "type": "cursor-list",
        "limit": 100,
        "size": 1,
        "cursor": "abc",
        "data": [
            {
                "id": "2026-12-01T10:01:00.840687Z#3458764513820034181-DDB",
                "context": {
                    "ip": "203.0.113.10",
                    "team": {"id": "3074457345618265000", "name": "Design"},
                    "organization": {"id": "3074457345618264000", "name": "Example"},
                },
                "object": {"id": "3074457345618261000", "name": "Jane Doe"},
                "createdAt": "2026-12-01T10:01:00.840Z",
                "details": {"authType": "SSO", "mfaFactorType": "NONE"},
                "createdBy": {
                    "type": "user",
                    "id": "3074457345618261000",
                    "name": "Jane Doe",
                    "email": "jane@example.com",
                },
                "event": "sign_in_succeeded",
                "category": "authentication",
            }
        ],
    })
    product.add_answer({
        "type": "cursor-list",
        "limit": 100,
        "size": 1,
        "cursor": None,
        "data": [
            {
                "id": "2026-12-01T10:02:00.840687Z#3458764513820034182-DDB",
                "context": {
                    "ip": "198.51.100.20",
                    "team": {"id": "3074457345618265000", "name": "Design"},
                    "organization": {"id": "3074457345618264000", "name": "Example"},
                },
                "object": {"id": "3074457345618262000", "name": "Sam Lee"},
                "createdAt": "2026-12-01T10:02:00.840Z",
                "details": {"authType": "PASSWORD"},
                "createdBy": {
                    "type": "user",
                    "id": "3074457345618261000",
                    "name": "Sam Lee",
                    "email": "sam@example.com",
                },
                "event": "sign_in_failed",
                "category": "authentication",
            }
        ],
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v2/audit/logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Miro
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
