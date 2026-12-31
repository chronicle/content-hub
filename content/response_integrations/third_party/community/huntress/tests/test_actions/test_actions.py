from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_incident_reports
from ..core.product import Huntress
from ..core.session import HuntressSession

if TYPE_CHECKING:
    from collections.abc import Callable

NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: HuntressSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_incident_reports_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: HuntressSession, action_output: MockActionOutput, product: Huntress
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "incident_reports": [
            {
                "id": 1,
                "account_id": 5,
                "agent_id": 12,
                "organization_id": 4,
                "platform": "windows",
                "severity": "low",
                "status": "closed",
                "subject": "LOW - Incident on laptop01",
                "summary": "Huntress detected a malicious scheduled task on this host. Delete the file and the task.",
                "body": "Content of the report",
                "indicator_types": ["footholds"],
                "indicator_counts": {
                    "footholds": 1,
                    "monitored_files": 0,
                    "process_detections": 0,
                    "ransomware_canaries": 0,
                    "antivirus_detections": 0,
                },
                "sent_at": "2026-12-01T09:30:00Z",
                "status_updated_at": "2026-12-01T10:00:00Z",
                "closed_at": "2026-12-01T10:00:00Z",
                "updated_at": NOW,
                "remediations": [{"type": "manual", "completed_at": None}],
            }
        ],
        "pagination": {"next_page_token": "abc"},
    })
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
    run(search_incident_reports, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 incident reports")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v1/incident_reports" for r in calls)


def test_search_incident_reports_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Huntress
) -> None:
    product.add_answer(None)
    run(search_incident_reports, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_incident_reports_refuses_a_wrong_period(
    run: Callable[..., None], action_output: MockActionOutput
) -> None:
    run(search_incident_reports, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
