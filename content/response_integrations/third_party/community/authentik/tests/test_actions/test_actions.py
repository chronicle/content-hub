from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from authentik.actions.search_events import SearchEvents

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from authentik.tests.conftest import ProductSession

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "pagination": {"next": 2, "previous": 0, "count": 3, "current": 1, "total_pages": 2},
            "results": [
                {
                    "pk": "e1",
                    "user": {"pk": 1, "username": "jane"},
                    "action": "login_failed",
                    "app": "authentik.events.signals",
                    "context": {"username": "jane"},
                    "client_ip": "203.0.113.10",
                    "created": NOW,
                }
            ],
        },
        {
            "pagination": {"next": 0, "previous": 1, "count": 3, "current": 2, "total_pages": 2},
            "results": [
                {
                    "pk": "e2",
                    "user": {"pk": 1, "username": "jane"},
                    "action": "login",
                    "app": "authentik.events.signals",
                    "context": {},
                    "client_ip": "203.0.113.10",
                    "created": NOW,
                },
                {
                    "pk": "e3",
                    "user": {"pk": 1, "username": "jane"},
                    "action": "logout",
                    "app": "authentik.events.signals",
                    "context": {},
                    "client_ip": "203.0.113.10",
                    "created": "2020-01-01T10:00:00.000000Z",
                },
            ],
        },
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 events")
    assert len(action.json_results) == 2
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/v3/events/events/" for r in requests)


def test_search_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
