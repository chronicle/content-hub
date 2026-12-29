from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_events
from ..core.product import NetBird
from ..core.session import NetBirdSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: NetBirdSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_events_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: NetBirdSession, action_output: MockActionOutput, product: NetBird
) -> None:
    product.add_answer({}, status=429)
    for body in [
        [
            {
                "id": "10",
                "timestamp": NOW,
                "activity": "Policy created",
                "activity_code": "policy.add",
                "initiator_id": "u1",
                "initiator_name": "Jane Doe",
                "initiator_email": "jane@example.com",
                "target_id": "p1",
                "meta": {"name": "Admins to servers"},
            },
            {
                "id": "9",
                "timestamp": "2020-01-01T10:00:00.473542Z",
                "activity": "User deleted",
                "activity_code": "user.delete",
                "initiator_id": "u1",
                "initiator_name": "Jane Doe",
                "initiator_email": "jane@example.com",
                "target_id": "u2",
                "meta": {},
            },
        ]
    ]:
        product.add_answer(body)
    run(search_audit_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 audit events")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/api/events/audit" for r in requests)


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
