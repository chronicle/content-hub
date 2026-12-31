from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Tines
from ..core.session import TinesSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: TinesSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: TinesSession, action_output: MockActionOutput, product: Tines
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "audit_logs": [
            {
                "id": 19990840,
                "created_at": "2026-12-01T10:35:21Z",
                "operation_name": "StoryItemsMovement",
                "inputs": {"storyId": 3480},
                "outputs": {},
                "request_ip": "203.0.113.10",
                "request_user_agent": "Mozilla/5.0",
                "tenant_id": 1,
                "user_id": 622,
                "user_email": "jane@example.com",
                "user_name": "Jane Doe",
                "source": "UI",
                "story_id": 3480,
            }
        ],
        "meta": {"next_page_number": 2, "per_page": 1, "pages": 2, "count": 2},
    })
    product.add_answer({
        "audit_logs": [
            {
                "id": 19990839,
                "created_at": "2026-12-01T10:30:21Z",
                "operation_name": "StoryItemsMovement",
                "inputs": {"storyId": 3480},
                "outputs": {},
                "request_ip": "203.0.113.10",
                "user_id": 622,
                "user_email": "jane@example.com",
                "user_name": "Jane Doe",
                "source": "API",
                "story_id": 3480,
            }
        ],
        "meta": {"next_page_number": None, "per_page": 1, "pages": 2, "count": 2},
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/api/v1/audit_logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Tines
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
