from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_audit_trail
from ..core.product import Scaleway
from ..core.session import ScalewaySession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: ScalewaySession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_audit_trail_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: ScalewaySession, action_output: MockActionOutput, product: Scaleway
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "events": [
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000001",
                "recorded_at": "2026-12-01T10:00:00.123456Z",
                "locality": "fr-par",
                "principal": {"id": "6170692e-7363-616c-6577-61792e636f6d"},
                "organization_id": "0aa9e8c4-1111-4a5b-8c6d-000000000001",
                "project_id": "0aa9e8c4-1111-4a5b-8c6d-000000000001",
                "source_ip": "203.0.113.10",
                "user_agent": "scaleway-cli/2.34.0",
                "product_name": "iam",
                "service_name": "scaleway.iam.v1alpha1.Api",
                "method_name": "CreateAPIKey",
                "resources": [{"id": "SCWXXXXXXXXXXXXXXXXX", "type": "iam_api_key", "name": None}],
                "request_id": "7a1c1a3e-0000-4000-8000-000000000001",
                "request_body": {"description": "example"},
                "status_code": 200,
            }
        ],
        "next_page_token": "abc",
    })
    product.add_answer({
        "events": [
            {
                "id": "5f0c1a3e-0000-4000-8000-000000000002",
                "recorded_at": "2026-12-01T10:05:00.123456Z",
                "locality": "fr-par",
                "principal": {"id": "6170692e-7363-616c-6577-61792e636f6d"},
                "organization_id": "0aa9e8c4-1111-4a5b-8c6d-000000000001",
                "project_id": "0aa9e8c4-1111-4a5b-8c6d-000000000001",
                "source_ip": "203.0.113.10",
                "user_agent": "scaleway-cli/2.34.0",
                "product_name": "iam",
                "service_name": "scaleway.iam.v1alpha1.Api",
                "method_name": "UpdateUser",
                "resources": [{"id": "u-1", "type": "iam_user", "name": "sam"}],
                "request_id": "7a1c1a3e-0000-4000-8000-000000000002",
                "request_body": {"description": "example"},
                "status_code": 200,
            }
        ],
        "next_page_token": None,
    })
    run(search_audit_trail, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 audit events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 3
    assert all(r.url.path == "/audit-trail/v1alpha1/regions/fr-par/events" for r in calls)


def test_search_audit_trail_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: Scaleway
) -> None:
    product.add_answer(None)
    run(search_audit_trail, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_audit_trail_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_audit_trail, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
