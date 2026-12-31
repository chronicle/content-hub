from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import Huntress

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: Huntress) -> None:
    product.add_answer({
        "incident_reports": [
            {
                "id": 2,
                "account_id": 5,
                "agent_id": 12,
                "organization_id": 4,
                "platform": "windows",
                "severity": "critical",
                "status": "sent",
                "subject": "CRITICAL - Incident on srv01",
                "summary": "Huntress detected a malicious scheduled task on this host. Delete the file and the task.",
                "body": "Content of the report",
                "indicator_types": ["ransomware_canaries"],
                "indicator_counts": {
                    "footholds": 1,
                    "monitored_files": 0,
                    "process_detections": 0,
                    "ransomware_canaries": 0,
                    "antivirus_detections": 0,
                },
                "sent_at": "2026-12-01T09:30:00Z",
                "status_updated_at": "2026-12-01T10:05:00Z",
                "closed_at": None,
                "updated_at": NOW,
                "remediations": [{"type": "manual", "completed_at": None}],
            }
        ],
        "pagination": {},
    })
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: Huntress
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: Huntress
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
