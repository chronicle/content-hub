from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_logs
from ..core.product import Airtable
from ..core.session import AirtableSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: AirtableSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_logs_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: AirtableSession, action_output: MockActionOutput, product: Airtable
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "events": [
            {
                "id": "01FYFFDE39BDDBC0HWK51R1GPF",
                "timestamp": "2026-12-01T10:00:00.000Z",
                "action": "createBase",
                "actor": {
                    "type": "user",
                    "user": {"id": "usrL2PNC5o3H4lBEi", "email": "jane@example.com", "name": "Jane Doe"},
                },
                "modelId": "appLkNDICXNqxSDhG",
                "modelType": "base",
                "payload": {"name": "My Base"},
                "payloadVersion": "1.0",
                "context": {
                    "actionId": "actxr1mLqZz1T35FA1",
                    "baseId": "appLkNDICXNqxSDhG",
                    "enterpriseAccountId": "entUBq2RGdihxl3vU",
                    "workspaceId": "wspmhESAta6clCCwF",
                },
                "origin": {
                    "ipAddress": "203.0.113.10",
                    "userAgent": "Mozilla/5.0",
                    "sessionId": "sesE3ulSADiRNhqAv",
                    "source": "client",
                },
            }
        ],
        "pagination": {"next": "abc", "previous": None},
    })
    product.add_answer({
        "events": [
            {
                "id": "01FYFFDE39BDDBC0HWK51R2GPF",
                "timestamp": "2026-12-01T10:05:00.000Z",
                "action": "addBaseInviteLink",
                "actor": {
                    "type": "user",
                    "user": {"id": "usrL2PNC5o3H4lBEi", "email": "jane@example.com", "name": "Jane Doe"},
                },
                "modelId": "appLkNDICXNqxSDhG",
                "modelType": "base",
                "payload": {"inviteId": "invJiqaXmPqq6Ec87"},
                "payloadVersion": "1.0",
                "context": {
                    "actionId": "actxr1mLqZz1T35FA2",
                    "baseId": "appLkNDICXNqxSDhG",
                    "enterpriseAccountId": "entUBq2RGdihxl3vU",
                    "workspaceId": "wspmhESAta6clCCwF",
                },
                "origin": {
                    "ipAddress": "203.0.113.10",
                    "userAgent": "Mozilla/5.0",
                    "sessionId": "sesE3ulSADiRNhqAv",
                    "source": "client",
                },
            }
        ],
        "pagination": {"next": None, "previous": "x"},
    })
    run(search_audit_logs, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit logs")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/v0/meta/enterpriseAccounts/test-value/auditLogEvents" for r in calls)


def test_search_audit_logs_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Airtable
) -> None:
    product.add_answer(None)
    run(search_audit_logs, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_logs_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_logs, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
