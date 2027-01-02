from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_team_events
from ..core.product import Dropbox
from ..core.session import DropboxSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: DropboxSession) -> list[MockRequest]:
    return [
        r.request
        for r in session.request_history
        if r.request.method.value == "POST" and not r.request.url.path.endswith("/token")
    ]


def test_search_team_events_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: DropboxSession, action_output: MockActionOutput, product: Dropbox
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_team_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 team events")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 4
    assert all(r.url.path in ("/2/team_log/get_events", "/2/team_log/get_events/continue") for r in requests)


def test_search_team_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_team_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
