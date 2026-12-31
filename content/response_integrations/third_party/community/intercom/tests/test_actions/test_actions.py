from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_activity_logs
from ..core.product import Intercom
from ..core.session import IntercomSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: IntercomSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_activity_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: IntercomSession, action_output: MockActionOutput, product: Intercom
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "type": "activity_log.list",
        "pages": {"type": "pages", "page": 1, "per_page": 250, "total_pages": 2},
        "activity_logs": [
            {
                "id": "b12d89d1-922f-4bec-b532-247bb581fd13",
                "performed_by": {"type": "admin", "id": "991267247", "email": "jane@example.com", "ip": "203.0.113.10"},
                "metadata": {"admin": {"id": 12, "first_name": "Sam"}},
                "created_at": 1796119620,
                "activity_type": "admin_deletion",
                "activity_description": "Jane Doe removed Sam Lee.",
            }
        ],
    })
    product.add_answer({
        "type": "activity_log.list",
        "pages": {"type": "pages", "page": 2, "per_page": 250, "total_pages": 2},
        "activity_logs": [
            {
                "id": "b12d89d1-922f-4bec-b532-247bb581fd12",
                "performed_by": {"type": "admin", "id": "991267247", "email": "jane@example.com", "ip": "203.0.113.10"},
                "metadata": {"before": "Before", "after": "After"},
                "created_at": 1796119500,
                "activity_type": "app_name_change",
                "activity_description": "Jane Doe changed the name of the workspace.",
            }
        ],
    })
    run(search_activity_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 activity logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/admins/activity_logs/search" for r in calls)


def test_search_activity_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Intercom
) -> None:
    product.add_answer(None)
    run(search_activity_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_activity_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_activity_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
