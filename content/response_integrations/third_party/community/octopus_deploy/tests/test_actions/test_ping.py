from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from integration_testing.platform.script_output import MockActionOutput
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..core.product import OctopusDeploy

if TYPE_CHECKING:
    from collections.abc import Callable


def test_ping_completes(run: Callable[..., None], action_output: MockActionOutput, product: OctopusDeploy) -> None:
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
    run(ping)
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_ping_with_wrong_credentials_fails_and_masks_them(
    run: Callable[..., None], action_output: MockActionOutput, product: OctopusDeploy
) -> None:
    product.add_answer({"message": "Unauthorized test-value"}, status=401)
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Unauthorized ***" in action_output.results.output_message


def test_ping_fails_when_the_server_is_unreachable(
    run: Callable[..., None], action_output: MockActionOutput, product: OctopusDeploy
) -> None:
    for _ in range(4):
        product.add_answer(requests.ConnectionError("unreachable"))
    run(ping)
    assert action_output.results.execution_state == ExecutionState.FAILED
