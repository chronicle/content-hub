from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_reports
from ..core.product import HackerOne
from ..core.session import HackerOneSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: HackerOneSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_reports_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: HackerOneSession, action_output: MockActionOutput, product: HackerOne
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": [
            {
                "id": "1001",
                "type": "report",
                "attributes": {
                    "title": "Stored XSS in the profile page",
                    "state": "triaged",
                    "created_at": "2026-12-01T09:00:00.000Z",
                    "last_activity_at": "2026-12-01T10:00:00.000Z",
                },
                "relationships": {"severity": {"data": {"attributes": {"rating": "high"}}}},
            }
        ],
        "links": {"next": "https://api.hackerone.com/v1/reports?page%5Bnumber%5D=2"},
    })
    product.add_answer({
        "data": [
            {
                "id": "1002",
                "type": "report",
                "attributes": {
                    "title": "Open redirect",
                    "state": "new",
                    "created_at": "2026-12-01T09:30:00.000Z",
                    "last_activity_at": "2026-12-01T10:30:00.000Z",
                },
                "relationships": {},
            }
        ],
        "links": {},
    })
    run(search_reports, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 reports")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v1/reports" for r in calls)


def test_search_reports_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: HackerOne
) -> None:
    product.add_answer(None)
    run(search_reports, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_reports_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_reports, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
