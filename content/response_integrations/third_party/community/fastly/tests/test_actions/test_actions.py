from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_log
from ..core.product import Fastly
from ..core.session import FastlySession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: FastlySession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_log_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: FastlySession, action_output: MockActionOutput, product: Fastly
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": [
            {
                "id": "5IH1",
                "type": "event",
                "attributes": {
                    "admin": False,
                    "created_at": "2026-12-01T10:05:10Z",
                    "customer_id": "c1",
                    "description": "Version 2 was activated",
                    "event_type": "version.activate",
                    "ip": "203.0.113.10",
                    "metadata": {"version_number": 2},
                    "service_id": "s1",
                    "user_id": "u1",
                },
            }
        ],
        "links": {"next": "https://api.fastly.com/events?page[number]=2"},
    })
    product.add_answer({
        "data": [
            {
                "id": "5IH0",
                "type": "event",
                "attributes": {
                    "admin": False,
                    "created_at": "2026-12-01T10:00:10Z",
                    "customer_id": "c1",
                    "description": "Version 1 was activated",
                    "event_type": "version.activate",
                    "ip": "203.0.113.10",
                    "metadata": {"version_number": 1},
                    "service_id": "s1",
                    "user_id": "u1",
                },
            }
        ],
        "links": {},
    })
    run(search_audit_log, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/events" for r in calls)


def test_search_audit_log_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Fastly
) -> None:
    product.add_answer(None)
    run(search_audit_log, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_log_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_log, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
