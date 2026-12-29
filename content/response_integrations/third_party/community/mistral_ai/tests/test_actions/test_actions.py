from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from mistral_ai.actions.search_audit_logs import SearchAuditLogs

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from mistral_ai.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        [{"created_at": "2026-12-01T10:00:00Z", "log_id": 1, "event_type": "api_key.created", "actor_type": "HUMAN"}]
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditLogs, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 audit log entries")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/v1/admin/audit-logs" for r in requests)


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditLogs, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
