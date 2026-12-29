from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from odoo.actions.search_record_changes import SearchRecordChanges
from odoo.actions.search_user_sessions import SearchUserSessions

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from odoo.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _posts(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_user_sessions_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        [
            {
                "id": 1,
                "user_id": [5, "Sam Smith"],
                "ip_address": "203.0.113.10",
                "country": "Spain",
                "city": "Madrid",
                "platform": "windows",
                "browser": "chrome",
                "device_type": "computer",
                "first_activity": "2026-12-01 10:00:00",
                "last_activity": "2026-12-01 10:00:00",
                "revoked": False,
            }
        ]
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchUserSessions, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 user sessions")
    assert len(action.json_results) == 1
    requests = _posts(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/json/2/res.device.log/search_read" for r in requests)


def test_search_user_sessions_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchUserSessions, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED


def test_search_record_changes_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        [
            {
                "id": 39,
                "create_date": "2026-12-01 10:00:30",
                "create_uid": [5, "Sam Smith"],
                "model": "res.partner.bank",
                "res_id": 3,
                "record_name": "Example Supplier",
                "message_type": "notification",
                "subtype_id": [2, "Note"],
                "tracking_value_ids": [6],
            }
        ]
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchRecordChanges, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 record changes")
    assert len(action.json_results) == 1
    requests = _posts(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/json/2/mail.message/search_read" for r in requests)


def test_search_record_changes_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchRecordChanges, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
