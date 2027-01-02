from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_events
from ..core.product import Authentik
from ..core.session import AuthentikSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: AuthentikSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_events_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: AuthentikSession, action_output: MockActionOutput, product: Authentik
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 events")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/api/v3/events/events/" for r in requests)


def test_search_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
