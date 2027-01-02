from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_exchange_logs, search_onedrive_logs, search_sharepoint_logs, search_teams_logs
from ..core.product import Filewall
from ..core.session import FilewallSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: FilewallSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_exchange_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: FilewallSession, action_output: MockActionOutput, product: Filewall
) -> None:
    product.add_answer({}, status=429)
    for body in [
        [
            {
                "application": "exchange",
                "event_type": "email_log",
                "event_id": "e-1",
                "timestamp": "2026-12-01 10:00:00",
                "status": "blocked",
                "subject": "Overdue invoice",
                "sender": "invoice@billing.example.net",
                "recipient": "jane@example.com",
                "attachments": [{"name": "invoice.docm", "status": "blocked", "block_reason": "antivirus"}],
            }
        ]
    ]:
        product.add_answer(body)
    run(search_exchange_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 email logs")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/api/v1/logs" for r in requests)


def test_search_exchange_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_exchange_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED


def test_search_sharepoint_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: FilewallSession, action_output: MockActionOutput, product: Filewall
) -> None:
    product.add_answer({}, status=429)
    for body in [
        [
            {
                "application": "sharepoint",
                "event_type": "file_log",
                "event_id": "e-1",
                "timestamp": "2026-12-01 10:00:00",
                "status": "blocked",
                "name": "report.docx",
                "owner": "jane@example.com",
                "block_reason": "antivirus",
            }
        ]
    ]:
        product.add_answer(body)
    run(search_sharepoint_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 SharePoint file logs")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/api/v1/logs" for r in requests)


def test_search_sharepoint_logs_refuses_a_wrong_period(
    run: Callable[..., None], action_output: MockActionOutput
) -> None:
    run(search_sharepoint_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED


def test_search_onedrive_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: FilewallSession, action_output: MockActionOutput, product: Filewall
) -> None:
    product.add_answer({}, status=429)
    for body in [
        [
            {
                "application": "onedrive",
                "event_type": "file_log",
                "event_id": "e-1",
                "timestamp": "2026-12-01 10:00:00",
                "status": "blocked",
                "name": "report.docx",
                "owner": "jane@example.com",
                "block_reason": "antivirus",
            }
        ]
    ]:
        product.add_answer(body)
    run(search_onedrive_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 OneDrive file logs")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/api/v1/logs" for r in requests)


def test_search_onedrive_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_onedrive_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED


def test_search_teams_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: FilewallSession, action_output: MockActionOutput, product: Filewall
) -> None:
    product.add_answer({}, status=429)
    for body in [
        [
            {
                "application": "teams",
                "event_type": "file_log",
                "event_id": "e-1",
                "timestamp": "2026-12-01 10:00:00",
                "status": "blocked",
                "name": "report.docx",
                "owner": "jane@example.com",
                "block_reason": "antivirus",
            }
        ]
    ]:
        product.add_answer(body)
    run(search_teams_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 Teams file logs")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/api/v1/logs" for r in requests)


def test_search_teams_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_teams_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
