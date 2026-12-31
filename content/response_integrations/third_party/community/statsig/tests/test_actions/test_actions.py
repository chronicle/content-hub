from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Statsig
from ..core.session import StatsigSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: StatsigSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries(
    run: Callable[..., None], script_session: StatsigSession, action_output: MockActionOutput, product: Statsig
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "message": "Audit logs read.",
        "data": [
            {
                "id": "evt3",
                "name": "new_checkout",
                "changeLog": "Deleted the gate",
                "actionType": "config_delete",
                "date": "Tue Dec 01 2026",
                "time": "10:10:00 GMT+0000 (Coordinated Universal Time)",
                "updatedBy": "Jane Doe",
                "updatedByUserID": "u-1",
                "modifierEmail": "jane@example.com",
                "changes": {"note": "example"},
                "tags": ["core"],
                "occurredAt": "2026-12-01T10:10:00Z",
            },
            {
                "id": "evt2",
                "name": "Sam Roe",
                "changeLog": "Updated the role",
                "actionType": "user_role_update",
                "date": "Tue Dec 01 2026",
                "time": "10:05:00 GMT+0000 (Coordinated Universal Time)",
                "updatedBy": "Jane Doe",
                "updatedByUserID": "u-1",
                "modifierEmail": "jane@example.com",
                "changes": {"note": "example"},
                "tags": ["core"],
                "occurredAt": "2026-12-01T10:05:00Z",
            },
        ],
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/console/v1/audit_logs" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Statsig
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
