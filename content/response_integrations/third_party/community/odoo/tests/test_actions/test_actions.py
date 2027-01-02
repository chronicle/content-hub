from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_record_changes, search_user_sessions
from ..core.product import Odoo
from ..core.session import OdooSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: OdooSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_user_sessions_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: OdooSession, action_output: MockActionOutput, product: Odoo
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_user_sessions, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 user sessions")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/json/2/res.device.log/search_read" for r in requests)


def test_search_user_sessions_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_user_sessions, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED


def test_search_record_changes_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: OdooSession, action_output: MockActionOutput, product: Odoo
) -> None:
    product.add_answer({}, status=429)
    for body in [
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
    ]:
        product.add_answer(body)
    run(search_record_changes, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 record changes")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/json/2/mail.message/search_read" for r in requests)


def test_search_record_changes_refuses_a_wrong_period(
    run: Callable[..., None], action_output: MockActionOutput
) -> None:
    run(search_record_changes, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
