from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_events
from ..core.product import Iru
from ..core.session import IruSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: IruSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_events_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: IruSession, action_output: MockActionOutput, product: Iru
) -> None:
    product.add_answer({}, status=429)
    for body in [
        {
            "next": "https://example.api.kandji.io/api/v1/audit/events?cursor=abc",
            "previous": None,
            "results": [
                {
                    "id": "01JNM15XZVZ64S00H7BAZKHE4A",
                    "action": "update",
                    "occurred_at": "2026-12-01T10:00:00.090682Z",
                    "actor_id": "u1",
                    "actor_type": "user",
                    "target_id": "t1",
                    "target_type": "api_token",
                    "target_component": "",
                    "new_state": {"label": "Example token"},
                    "metadata": {},
                }
            ],
        },
        {
            "next": None,
            "previous": None,
            "results": [
                {
                    "id": "01JNGZW47KZKPXE1JWCFE4PHDW",
                    "action": "delete",
                    "occurred_at": "2026-12-01T09:00:00.253454Z",
                    "actor_id": "u1",
                    "actor_type": "user",
                    "target_id": "b1",
                    "target_type": "blueprint",
                    "target_component": "",
                    "new_state": {"name": "Retired Blueprint"},
                    "metadata": {},
                }
            ],
        },
    ]:
        product.add_answer(body)
    run(search_audit_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/api/v1/audit/events" for r in requests)


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
