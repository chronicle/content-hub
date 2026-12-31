from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_events
from ..core.product import OctopusDeploy
from ..core.session import OctopusDeploySession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _requests(session: OctopusDeploySession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_events_retries(
    run: Callable[..., None],
    script_session: OctopusDeploySession,
    action_output: MockActionOutput,
    product: OctopusDeploy,
) -> None:
    product.add_answer({}, status=429)
    product.add_answer(requests.ConnectionError("reset"))
    product.add_answer({
        "ItemType": "Event",
        "TotalResults": 2,
        "Items": [
            {
                "Id": "Events-3",
                "RelatedDocumentIds": ["Projects-1"],
                "Category": "Deleted",
                "UserId": "Users-1",
                "Username": "jane@example.com",
                "IsService": False,
                "IdentityEstablishedWith": "Session cookie",
                "UserAgent": "Mozilla/5.0 (X11; Linux x86_64)",
                "Occurred": "2026-12-01T10:10:00.000+00:00",
                "Message": "Project shop was deleted",
                "MessageHtml": "<p>Project shop was deleted</p>",
                "MessageReferences": [],
                "Comments": None,
                "Details": None,
                "ChangeDetails": {"DocumentContext": None, "Differences": []},
                "SpaceId": "Spaces-1",
                "IpAddress": "203.0.113.10",
                "ActorType": "User",
                "Links": {"Self": "/api/events/Events-3"},
            },
            {
                "Id": "Events-2",
                "RelatedDocumentIds": ["Users-1"],
                "Category": "ApiKeyCreated",
                "UserId": "Users-1",
                "Username": "jane@example.com",
                "IsService": False,
                "IdentityEstablishedWith": "Session cookie",
                "UserAgent": "Mozilla/5.0 (X11; Linux x86_64)",
                "Occurred": "2026-12-01T10:05:00.000+00:00",
                "Message": "API key ci was created",
                "MessageHtml": "<p>API key ci was created</p>",
                "MessageReferences": [],
                "Comments": None,
                "Details": None,
                "ChangeDetails": {"DocumentContext": None, "Differences": []},
                "SpaceId": "Spaces-1",
                "IpAddress": "203.0.113.10",
                "ActorType": "User",
                "Links": {"Self": "/api/events/Events-2"},
            },
        ],
    })
    run(search_events, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 2 events")
    assert len(action_output.results.json_output.json_result) == 2
    calls = _requests(script_session)
    # The mock session does not record the lost connection.
    assert len(calls) == 2
    assert all(r.url.path == "/api/events" for r in calls)


def test_search_events_accepts_a_null_answer(
    run: Callable[..., None], action_output: MockActionOutput, product: OctopusDeploy
) -> None:
    product.add_answer(None)
    run(search_events, PARAMETERS)
    assert "NoneType" not in action_output.results.output_message


def test_search_events_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_events, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
