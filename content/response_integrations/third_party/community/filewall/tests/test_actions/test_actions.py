from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from filewall.actions.search_exchange_logs import SearchExchangeLogs
from filewall.actions.search_onedrive_logs import SearchOneDriveLogs
from filewall.actions.search_sharepoint_logs import SearchSharePointLogs
from filewall.actions.search_teams_logs import SearchTeamsLogs

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from filewall.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_exchange_logs_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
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
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchExchangeLogs, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 email logs")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/v1/logs" for r in requests)


def test_search_exchange_logs_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchExchangeLogs, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED


def test_search_sharepoint_logs_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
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
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchSharePointLogs, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 SharePoint file logs")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/v1/logs" for r in requests)


def test_search_sharepoint_logs_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchSharePointLogs, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED


def test_search_onedrive_logs_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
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
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchOneDriveLogs, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 OneDrive file logs")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/v1/logs" for r in requests)


def test_search_onedrive_logs_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchOneDriveLogs, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED


def test_search_teams_logs_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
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
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchTeamsLogs, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 Teams file logs")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/v1/logs" for r in requests)


def test_search_teams_logs_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchTeamsLogs, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
