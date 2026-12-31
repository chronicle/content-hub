from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import LangSmith

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: LangSmith) -> None:
    product.add_answer({
        "items": [
            {
                "class_uid": 6003,
                "class_name": "API Activity",
                "category_uid": 6,
                "category_name": "Application Activity",
                "severity_id": 99,
                "type_uid": 600301,
                "activity_id": 1,
                "activity_name": "Create",
                "status_id": 1,
                "status": "Success",
                "time": 1796119500000,
                "metadata": {"uid": "5f0c1a3e-0000-4000-8000-000000000002"},
                "api": {"operation": "update_sso_settings"},
                "http_request": {"http_method": "POST"},
                "http_response": {"code": 200},
                "actor": {"user": {"uid": "u-1", "credential_uid": None}},
                "src_endpoint": {"ip": "203.0.113.10", "port": 443, "intermediate_ips": []},
                "resources": [{"uid": "res-1"}],
                "unmapped": {"note": "example"},
            }
        ],
        "next_cursor": None,
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: LangSmith
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: LangSmith
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
