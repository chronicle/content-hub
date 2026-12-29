from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_email_events, search_link_clicks, search_phishing_reports
from ..core.product import KnowBe4Defend
from ..core.session import KnowBe4DefendSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: KnowBe4DefendSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_email_events_retries_and_reads_all_pages(
    run: Callable[..., None],
    script_session: KnowBe4DefendSession,
    action_output: MockActionOutput,
    product: KnowBe4Defend,
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_email_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 email events")
    assert len(action_output.results.json_output.json_result) == 2
    requests = _requests(script_session)
    assert len(requests) == 3
    assert all(r.url.path == "/V1/events" for r in requests)


def test_search_email_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_email_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED


def test_search_link_clicks_retries_and_reads_all_pages(
    run: Callable[..., None],
    script_session: KnowBe4DefendSession,
    action_output: MockActionOutput,
    product: KnowBe4Defend,
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_link_clicks, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 link clicks")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/V1/events/linkClick" for r in requests)


def test_search_link_clicks_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_link_clicks, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED


def test_search_phishing_reports_retries_and_reads_all_pages(
    run: Callable[..., None],
    script_session: KnowBe4DefendSession,
    action_output: MockActionOutput,
    product: KnowBe4Defend,
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_phishing_reports, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 phishing reports")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/V1/report/phish" for r in requests)


def test_search_phishing_reports_refuses_a_wrong_period(
    run: Callable[..., None], action_output: MockActionOutput
) -> None:
    run(search_phishing_reports, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
