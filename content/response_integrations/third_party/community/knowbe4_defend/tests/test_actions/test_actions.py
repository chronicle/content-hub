from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from knowbe4_defend.actions.search_email_events import SearchEmailEvents
from knowbe4_defend.actions.search_link_clicks import SearchLinkClicks
from knowbe4_defend.actions.search_phishing_reports import SearchPhishingReports

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from knowbe4_defend.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_email_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "count": 2,
            "page": 1,
            "items": [
                {
                    "event": "EmailReceived",
                    "time": "2026-12-01T10:00:00Z",
                    "email": {
                        "rcptTo": ["jane@example.com"],
                        "mailFrom": "bounce@billing.example.net",
                        "threat": "dangerous",
                        "subject": "Overdue invoice",
                        "senderIP": "203.0.113.10",
                    },
                }
            ],
        },
        {
            "count": 2,
            "page": 2,
            "items": [
                {
                    "event": "PhishReported",
                    "time": "2026-12-01T10:07:00Z",
                    "email": {"rcptTo": ["sam@example.com"], "threat": "suspicious"},
                }
            ],
        },
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchEmailEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 2 email events")
    assert len(action.json_results) == 2
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/V1/events" for r in requests)


def test_search_email_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchEmailEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED


def test_search_link_clicks_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "count": 1,
            "page": 1,
            "items": [
                {
                    "event": "EmailLinkClicked",
                    "time": "2026-12-01T10:05:00Z",
                    "linkClicked": "login.example.org",
                    "email": {"rcptTo": ["jane@example.com"], "threat": "dangerous", "subject": "Overdue invoice"},
                }
            ],
        }
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchLinkClicks, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 link clicks")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/V1/events/linkClick" for r in requests)


def test_search_link_clicks_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchLinkClicks, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED


def test_search_phishing_reports_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "count": 1,
            "page": 1,
            "items": [
                {
                    "event": "PhishReported",
                    "time": "2026-12-01T10:07:00Z",
                    "comment": "Looks like phishing",
                    "email": {"rcptTo": ["sam@example.com"], "threat": "suspicious"},
                }
            ],
        }
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchPhishingReports, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 phishing reports")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/V1/report/phish" for r in requests)


def test_search_phishing_reports_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchPhishingReports, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
