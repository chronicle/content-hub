from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_events, search_item_usages, search_sign_in_attempts
from ..core.product import OnePassword
from ..core.session import OnePasswordSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: OnePasswordSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "POST"]


def test_search_sign_in_attempts_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: OnePasswordSession, action_output: MockActionOutput, product: OnePassword
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "cursor": "abc",
        "has_more": True,
        "items": [
            {
                "uuid": "s1",
                "session_uuid": "x1",
                "timestamp": "2026-12-01T10:00:00Z",
                "category": "credentials_failed",
                "type": "password_secret_bad",
                "country": "FR",
                "target_user": {"uuid": "u1", "name": "Jane Doe", "email": "jane@example.com"},
                "client": {"app_name": "1Password Browser Extension", "ip_address": "203.0.113.10"},
            }
        ],
    })
    product.add_answer({
        "cursor": "def",
        "has_more": False,
        "items": [
            {
                "uuid": "s2",
                "session_uuid": "x2",
                "timestamp": "2026-12-01T10:01:00Z",
                "category": "success",
                "type": "credentials_ok",
                "country": "FR",
                "target_user": {"uuid": "u1", "name": "Jane Doe", "email": "jane@example.com"},
                "client": {"app_name": "1Password Browser Extension", "ip_address": "203.0.113.10"},
            }
        ],
    })
    run(search_sign_in_attempts, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 sign-in attempts")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/api/v2/signinattempts" for r in calls)


def test_search_sign_in_attempts_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: OnePassword
) -> None:
    product.add_answer(None)
    run(search_sign_in_attempts, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_sign_in_attempts_refuses_a_wrong_period(
    run: Callable[..., None], action_output: MockActionOutput
) -> None:
    run(search_sign_in_attempts, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED


def test_search_item_usages_retries(
    run: Callable[..., None], script_session: OnePasswordSession, action_output: MockActionOutput, product: OnePassword
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "cursor": "abc",
        "has_more": False,
        "items": [
            {
                "uuid": "i1",
                "timestamp": "2026-12-01T10:00:00Z",
                "used_version": 1,
                "vault_uuid": "v1",
                "item_uuid": "t1",
                "action": "reveal",
                "user": {"uuid": "u1", "name": "Jane Doe", "email": "jane@example.com"},
                "client": {"app_name": "1Password for Mac", "ip_address": "203.0.113.10"},
            }
        ],
    })
    run(search_item_usages, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 item usages")
    assert len(action_output.results.json_output.json_result) == 1
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/api/v2/itemusages" for r in calls)


def test_search_item_usages_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: OnePassword
) -> None:
    product.add_answer(None)
    run(search_item_usages, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_item_usages_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_item_usages, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED


def test_search_audit_events_retries(
    run: Callable[..., None], script_session: OnePasswordSession, action_output: MockActionOutput, product: OnePassword
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "cursor": "abc",
        "has_more": False,
        "items": [
            {
                "uuid": "a1",
                "timestamp": "2026-12-01T10:00:00Z",
                "actor_uuid": "u1",
                "actor_details": {"uuid": "u1", "name": "Jane Doe", "email": "jane@example.com"},
                "action": "join",
                "object_type": "gm",
                "object_uuid": "g1",
                "session": {"ip": "203.0.113.10"},
            }
        ],
    })
    run(search_audit_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 audit events")
    assert len(action_output.results.json_output.json_result) == 1
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/api/v2/auditevents" for r in calls)


def test_search_audit_events_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: OnePassword
) -> None:
    product.add_answer(None)
    run(search_audit_events, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
