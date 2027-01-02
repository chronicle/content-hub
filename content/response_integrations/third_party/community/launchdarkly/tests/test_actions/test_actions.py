from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_log
from ..core.product import LaunchDarkly
from ..core.session import LaunchDarklySession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: LaunchDarklySession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_log_retries_and_reads_all_pages(
    run: Callable[..., None],
    script_session: LaunchDarklySession,
    action_output: MockActionOutput,
    product: LaunchDarkly,
) -> None:
    product.add_answer({}, status=429)
    for body in [
        {
            "items": [{"_id": "a1", "date": 1796119200000, "kind": "flag", "title": "Jane turned on the flag"}],
            "_links": {"next": {"href": "/api/v2/auditlog?before=1&limit=20"}},
        },
        {
            "items": [{"_id": "a2", "date": 1796119100000, "kind": "token", "title": "Sam created the access token"}],
            "_links": {},
        },
    ]:
        product.add_answer(body)
    run(search_audit_log, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit log entries")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/api/v2/auditlog" for r in requests)


def test_search_audit_log_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_log, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
