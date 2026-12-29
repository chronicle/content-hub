from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from pulumi_cloud.actions.search_audit_logs import SearchAuditLogs

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from pulumi_cloud.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "continuationToken": "1796119100",
            "auditLogEvents": [
                {
                    "timestamp": 1796119200,
                    "sourceIP": "203.0.113.10",
                    "event": "member-added",
                    "description": "A member was added to an organization.",
                    "user": {"name": "Jane Doe", "githubLogin": "jane"},
                    "reqOrgAdmin": True,
                }
            ],
        },
        {
            "auditLogEvents": [
                {
                    "timestamp": 1796119100,
                    "sourceIP": "203.0.113.10",
                    "event": "stack-deleted",
                    "description": "Deleted the stack prod.",
                    "user": {"name": "Jane Doe", "githubLogin": "jane"},
                }
            ]
        },
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditLogs, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 audit log events")
    assert len(action.json_results) == 2
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/orgs/test-value/auditlogs/v2" for r in requests)


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditLogs, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
