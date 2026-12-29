from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from jumpcloud.actions.search_directory_insights import SearchDirectoryInsights

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from jumpcloud.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _posts(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_directory_insights_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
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
    ]
    answers.extend([(429, {}), *((200, *page) for page in pages)])
    action = run(SearchDirectoryInsights, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 events")
    assert len(action.json_results) == 2
    requests = _posts(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/insights/directory/v1/events" for r in requests)


def test_search_directory_insights_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchDirectoryInsights, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
