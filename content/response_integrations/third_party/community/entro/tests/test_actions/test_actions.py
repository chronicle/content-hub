from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_exposed_secrets
from ..core.product import Entro
from ..core.session import EntroSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "87600", "Max Results To Return": "50"}


def _requests(session: EntroSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_exposed_secrets_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: EntroSession, action_output: MockActionOutput, product: Entro
) -> None:
    product.add_answer({}, status=429)
    product.add_answer([
        {"results": None, "date": "2026-12-01T09:00:00.000Z"},
        {
            "results": {"request_id": "dc7b0d91-ad2e-4783-b7bf-a760445a01c6", "secrets": []},
            "date": "2026-12-01T10:00:00.000Z",
        },
        {
            "results": {
                "request_id": "105d6a3d-6468-4fcc-994e-f525011c53cf",
                "secrets": [{"secret_type": "AWS_ACCESS_KEY_ID", "exposed_value": "example", "line_number": 878}],
            },
            "date": "2026-12-01T10:05:00.000Z",
        },
    ])
    run(search_exposed_secrets, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 exposed secrets")
    assert len(action_output.results.json_output.json_result) == 1
    # The value of a secret must never reach a case.
    assert "exposed_value" not in str(action_output.results.json_output.json_result)
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/v1/scan/auditLogs" for r in requests)


def test_search_exposed_secrets_refuses_a_wrong_period(
    run: Callable[..., None], action_output: MockActionOutput
) -> None:
    run(search_exposed_secrets, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
