from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_directory_insights
from ..core.product import JumpCloud
from ..core.session import JumpCloudSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: JumpCloudSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_directory_insights_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: JumpCloudSession, action_output: MockActionOutput, product: JumpCloud
) -> None:
    product.add_answer({}, status=429)
    for body, headers in [
        (
            [
                {
                    "id": "63c2-1",
                    "timestamp": "2026-12-01T10:00:00.495Z",
                    "service": "directory",
                    "event_type": "user_login_attempt",
                    "success": False,
                    "client_ip": "203.0.113.10",
                    "initiated_by": {"type": "user", "email": "jane@example.com"},
                }
            ],
            {"X-Search_after": '[1796119200495, "63c2-1"]'},
        ),
        (
            [
                {
                    "id": "63c2-2",
                    "timestamp": "2026-12-01T09:00:00.495Z",
                    "service": "directory",
                    "event_type": "admin_login_attempt",
                    "success": True,
                    "client_ip": "203.0.113.10",
                    "initiated_by": {"type": "admin", "email": "sam@example.com"},
                }
            ],
            {},
        ),
    ]:
        product.add_answer(body, headers=dict(headers))
    run(search_directory_insights, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 events")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/insights/directory/v1/events" for r in requests)


def test_search_directory_insights_refuses_a_wrong_period(
    run: Callable[..., None], action_output: MockActionOutput
) -> None:
    run(search_directory_insights, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
