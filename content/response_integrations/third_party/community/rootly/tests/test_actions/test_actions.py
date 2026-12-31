from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audits
from ..core.product import Rootly
from ..core.session import RootlySession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: RootlySession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audits_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: RootlySession, action_output: MockActionOutput, product: Rootly
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": [
            {
                "id": "1",
                "type": "audits",
                "attributes": {
                    "event": "create",
                    "event_display": "Created",
                    "created_at": "2026-12-01T10:00:00.000Z",
                    "item_type": "ApiKey",
                    "item_type_display": "API Key",
                    "item_id": "item-1",
                    "user_id": 1001,
                    "user_name": "Jane Doe",
                    "user_email": "jane@example.com",
                    "ip_address": "203.0.113.10",
                    "user_agent": "Mozilla/5.0 (X11; Linux x86_64)",
                    "request_id": "req-1",
                    "session_id": "ses-1",
                    "object": {"name": "example"},
                    "object_changes": {"name": [None, "example"]},
                },
            }
        ],
        "meta": {"current_page": 1, "next_page": 2},
    })
    product.add_answer({
        "data": [
            {
                "id": "2",
                "type": "audits",
                "attributes": {
                    "event": "update",
                    "event_display": "Updated",
                    "created_at": "2026-12-01T10:05:00.000Z",
                    "item_type": "Role",
                    "item_type_display": "Role",
                    "item_id": "item-2",
                    "user_id": 1001,
                    "user_name": "Jane Doe",
                    "user_email": "jane@example.com",
                    "ip_address": "203.0.113.10",
                    "user_agent": "Mozilla/5.0 (X11; Linux x86_64)",
                    "request_id": "req-2",
                    "session_id": "ses-1",
                    "object": {"name": "example"},
                    "object_changes": {"name": [None, "example"]},
                },
            }
        ],
        "meta": {"current_page": 2, "next_page": None},
    })
    run(search_audits, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audits")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v1/audits" for r in calls)


def test_search_audits_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Rootly
) -> None:
    product.add_answer(None)
    run(search_audits, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audits_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audits, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
