from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_trail
from ..core.product import RingCentral
from ..core.session import RingCentralSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: RingCentralSession) -> list[MockRequest]:
    return [
        r.request
        for r in session.request_history
        if r.request.method.value == "POST" and not r.request.url.path.endswith("/token")
    ]


def test_search_audit_trail_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: RingCentralSession, action_output: MockActionOutput, product: RingCentral
) -> None:
    product.add_answer({}, status=429)
    for body in [
        {
            "records": [
                {
                    "id": "9835bead-1",
                    "eventTime": "2026-12-01T10:10:00.000Z",
                    "initiator": {"name": "Jane Doe", "role": "Super Admin"},
                    "actionId": "CHANGE_SECRET_INFO",
                    "eventType": "UPDATE",
                    "target": {"objectType": "Extension", "name": "Sam Smith"},
                    "clientIp": "203.0.113.10",
                }
            ],
            "paging": {"page": 1, "perPage": 200},
        }
    ]:
        product.add_answer(body)
    run(search_audit_trail, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 audit records")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/restapi/v1.0/account/~/audit-trail/search" for r in requests)


def test_search_audit_trail_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_trail, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
