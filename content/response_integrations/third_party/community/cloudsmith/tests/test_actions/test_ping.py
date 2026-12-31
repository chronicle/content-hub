from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Cloudsmith

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Cloudsmith) -> None:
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
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Cloudsmith
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Cloudsmith
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
