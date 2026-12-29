from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_events
from ..core.product import Buildkite
from ..core.session import BuildkiteSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: BuildkiteSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_events_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: BuildkiteSession, action_output: MockActionOutput, product: Buildkite
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_audit_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/v2/organizations/test-value/audit_events" for r in requests)


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
