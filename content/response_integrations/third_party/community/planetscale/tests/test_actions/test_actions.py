from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import PlanetScale
from ..core.session import PlanetScaleSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: PlanetScaleSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: PlanetScaleSession, action_output: MockActionOutput, product: PlanetScale
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "type": "list",
        "has_next": True,
        "cursor_end": "c1",
        "data": [
            {
                "id": "AuditLogEvent3",
                "type": "AuditLogEvent",
                "actor_id": "qxd2jrkkt9d3",
                "actor_type": "User",
                "actor_display_name": "Jane Doe",
                "auditable_id": "ez7qwzkqrsh2",
                "auditable_type": "Database",
                "auditable_display_name": "orders",
                "target_id": "t1",
                "target_type": "DatabaseBranch",
                "target_display_name": "old",
                "action": "deleted",
                "audit_action": "database_branch.deleted",
                "location": "Paris, France",
                "asn": 64500,
                "asn_organization": "Example Telecom",
                "remote_ip": "203.0.113.10",
                "created_at": NOW,
                "updated_at": "2026-12-01T10:07:00.000Z",
                "metadata": {"name": "old"},
            }
        ],
    })
    product.add_answer({
        "type": "list",
        "has_next": False,
        "cursor_end": "c2",
        "data": [
            {
                "id": "AuditLogEvent2",
                "type": "AuditLogEvent",
                "actor_id": "qxd2jrkkt9d3",
                "actor_type": "User",
                "actor_display_name": "Jane Doe",
                "auditable_id": "ez7qwzkqrsh2",
                "auditable_type": "Database",
                "auditable_display_name": "orders",
                "target_id": "t1",
                "target_type": "DatabaseBranch",
                "target_display_name": "staging",
                "action": "created",
                "audit_action": "database_branch.created",
                "location": "Paris, France",
                "asn": 64500,
                "asn_organization": "Example Telecom",
                "remote_ip": "203.0.113.10",
                "created_at": NOW,
                "updated_at": "2026-12-01T10:05:00.000Z",
                "metadata": {"name": "staging"},
            }
        ],
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v1/organizations/test-value/audit-log" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: PlanetScale
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
