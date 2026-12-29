from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from buildkite.actions.search_audit_events import SearchAuditEvents

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from buildkite.tests.conftest import ProductSession

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "items": [
                {
                    "uuid": "01a-1",
                    "type": "APIAccessTokenCreatedEvent",
                    "occurred_at": NOW,
                    "actor": {"type": "USER", "name": "Jane Doe"},
                    "subject": {"type": "API_ACCESS_TOKEN", "name": "ci-token"},
                    "context": {"request_ip_address": "203.0.113.10"},
                    "data": {},
                }
            ],
            "links": {
                "next": "https://api.buildkite.com/v2/organizations/test-value/audit_events?per_page=100&after=abc"
            },
        },
        {
            "items": [
                {
                    "uuid": "01a-2",
                    "type": "PipelineUpdatedEvent",
                    "occurred_at": NOW,
                    "actor": {"type": "USER", "name": "Jane Doe"},
                    "subject": {"type": "PIPELINE", "name": "deploy"},
                    "context": {},
                    "data": {},
                },
                {
                    "uuid": "01a-3",
                    "type": "PipelineDeletedEvent",
                    "occurred_at": "2020-01-01T10:00:00.000Z",
                    "actor": {"type": "USER", "name": "Sam Smith"},
                    "subject": {"type": "PIPELINE", "name": "old"},
                    "context": {},
                    "data": {},
                },
            ],
            "links": {
                "next": "https://api.buildkite.com/v2/organizations/test-value/audit_events?per_page=100&after=def"
            },
        },
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchAuditEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 audit events")
    assert len(action.json_results) == 2
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/v2/organizations/test-value/audit_events" for r in requests)


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchAuditEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
