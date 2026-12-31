from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_trail
from ..core.product import HcpTerraform
from ..core.session import HcpTerraformSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: HcpTerraformSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_trail_retries_and_reads_all_pages(
    run: Callable[..., None],
    script_session: HcpTerraformSession,
    action_output: MockActionOutput,
    product: HcpTerraform,
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "data": [
            {
                "id": "ae66e491",
                "version": "0",
                "type": "Resource",
                "timestamp": NOW,
                "auth": {
                    "accessor_id": "user-1",
                    "description": "jane",
                    "type": "Client",
                    "impersonator_id": None,
                    "organization_id": "org-1",
                },
                "request": {"id": "r1"},
                "resource": {"id": "at-1", "type": "authentication_token", "action": "create", "meta": None},
            }
        ],
        "pagination": {"current_page": 1, "prev_page": None, "next_page": 2, "total_pages": 2, "total_count": 2},
    })
    product.add_answer({
        "data": [
            {
                "id": "ae66e492",
                "version": "0",
                "type": "Resource",
                "timestamp": NOW,
                "auth": {
                    "accessor_id": "user-2",
                    "description": "sam",
                    "type": "Client",
                    "impersonator_id": None,
                    "organization_id": "org-1",
                },
                "request": {"id": "r2"},
                "resource": {"id": "run-1", "type": "run", "action": "apply", "meta": None},
            }
        ],
        "pagination": {"current_page": 2, "prev_page": 1, "next_page": None, "total_pages": 2, "total_count": 2},
    })
    run(search_audit_trail, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/api/v2/organization/audit-trail" for r in calls)


def test_search_audit_trail_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: HcpTerraform
) -> None:
    product.add_answer(None)
    run(search_audit_trail, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_trail_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_trail, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
