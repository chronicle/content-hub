from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import PlanetScale

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: PlanetScale) -> None:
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
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: PlanetScale
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: PlanetScale
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
