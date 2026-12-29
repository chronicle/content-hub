from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from dropbox_business.actions.search_team_events import SearchTeamEvents

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from dropbox_business.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _posts(session: ProductSession) -> list[Any]:
    return [
        r.request
        for r in session.request_history
        if r.request.method.value == "POST" and not r.request.url.path.endswith("/token")
    ]


def test_search_team_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "events": [
                {
                    "timestamp": "2026-12-01T10:00:00Z",
                    "event_category": {".tag": "logins"},
                    "actor": {".tag": "user", "user": {".tag": "team_member", "email": "jane@example.com"}},
                    "origin": {"geo_location": {"country": "FR", "ip_address": "203.0.113.10"}},
                    "event_type": {".tag": "login_fail", "description": "Failed to sign in"},
                }
            ],
            "cursor": "c1",
            "has_more": True,
        },
        {"events": [], "cursor": "c2", "has_more": True},
        {
            "events": [
                {
                    "timestamp": "2026-12-01T10:05:00Z",
                    "event_category": {".tag": "sharing"},
                    "actor": {".tag": "user", "user": {".tag": "team_member", "email": "jane@example.com"}},
                    "event_type": {".tag": "shared_link_create", "description": "Created a shared link"},
                }
            ],
            "cursor": "c3",
            "has_more": False,
        },
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchTeamEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 team events")
    assert len(action.json_results) == 2
    requests = _posts(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path in ("/2/team_log/get_events", "/2/team_log/get_events/continue") for r in requests)


def test_search_team_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchTeamEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
