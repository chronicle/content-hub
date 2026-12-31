from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Cloudsmith
from ..core.session import CloudsmithSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: CloudsmithSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries(
    run: Callable[..., None], script_session: CloudsmithSession, action_output: MockActionOutput, product: Cloudsmith
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer([
        {
            "actor": "jane-doe",
            "actor_ip_address": "203.0.113.10",
            "actor_kind": "user",
            "actor_location": {
                "city": "Paris",
                "continent": "Europe",
                "country": "France",
                "country_code": "FR",
                "latitude": "48.85",
                "longitude": "2.35",
                "postal_code": "75001",
            },
            "actor_slug_perm": "aBcDeF",
            "actor_url": "https://api.cloudsmith.io/v1/users/profile/jane-doe/",
            "context": "",
            "event": "repository.delete",
            "event_at": NOW,
            "object": "old",
            "object_kind": "repository",
            "object_slug_perm": "xYz123",
            "target": "example",
            "target_kind": "namespace",
            "target_slug_perm": "nMe456",
            "uuid": "5f429b01-b1e0-4f82-8767-a41013ec2da3",
        },
        {
            "actor": "jane-doe",
            "actor_ip_address": "203.0.113.10",
            "actor_kind": "user",
            "actor_location": {
                "city": "Paris",
                "continent": "Europe",
                "country": "France",
                "country_code": "FR",
                "latitude": "48.85",
                "longitude": "2.35",
                "postal_code": "75001",
            },
            "actor_slug_perm": "aBcDeF",
            "actor_url": "https://api.cloudsmith.io/v1/users/profile/jane-doe/",
            "context": "",
            "event": "entitlement.create",
            "event_at": NOW,
            "object": "ci-token",
            "object_kind": "entitlement",
            "object_slug_perm": "xYz123",
            "target": "example",
            "target_kind": "namespace",
            "target_slug_perm": "nMe456",
            "uuid": "5f429b01-b1e0-4f82-8767-a41013ec2da2",
        },
    ])
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/v1/audit-log/test-value/" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Cloudsmith
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
