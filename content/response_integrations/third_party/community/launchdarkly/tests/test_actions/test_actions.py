from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from launchdarkly.actions.search_audit_log import SearchAuditLog

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from launchdarkly.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_log_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "items": [{"_id": "a1", "date": 1796119200000, "kind": "flag", "title": "Jane turned on the flag"}],
            "_links": {"next": {"href": "/api/v2/auditlog?before=1&limit=20"}},
        },
        {
            "items": [{"_id": "a2", "date": 1796119100000, "kind": "token", "title": "Sam created the access token"}],
            "_links": {},
        },
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditLog, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 audit log entries")
    assert len(action.json_results) == 2
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/v2/auditlog" for r in requests)


def test_search_audit_log_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditLog, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
