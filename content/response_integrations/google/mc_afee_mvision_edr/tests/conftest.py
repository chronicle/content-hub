# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from unittest.mock import MagicMock

import pytest
import requests
from soar_sdk.SiemplifyDataModel import DomainEntityInfo

from ..actions import (
    EnrichEndpoint,
    KillProcess,
    QuarantineEndpoint,
    RemoveFile,
    StopAndRemoveContent,
    UnquarantineEndpoint,
)
from ..core import McAfeeMvisionEDRManager

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.types import SingleJson

API_ROOT = "https://edr.example.test/"
LOGIN_API_ROOT = "https://iam.example.test/iam/v1.0/token"

ACTION_MODULES = (
    EnrichEndpoint,
    QuarantineEndpoint,
    UnquarantineEndpoint,
    KillProcess,
    RemoveFile,
    StopAndRemoveContent,
)


@dataclass(slots=True)
class ActionOutput:
    """Captured outputs emitted by a SiemplifyAction execution."""

    output_message: str = ""
    result_value: object = None
    status: int | None = None
    updated_entities: list[DomainEntityInfo] = field(default_factory=list)
    json_result: object = None
    entity_tables: dict[str, object] = field(default_factory=dict)


class FakeResponse:
    """Minimal HTTP response double for requests.Session calls."""

    def __init__(self, payload: SingleJson, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code
        self.content = b""

    def json(self) -> SingleJson:
        """Return the configured JSON payload."""
        return self._payload

    def raise_for_status(self) -> None:
        """Raise HTTPError for non-2xx status codes."""
        if self.status_code >= 400:
            error = requests.HTTPError(f"HTTP {self.status_code}")
            error.response = self  # type: ignore[assignment]
            raise error


class FakeSession:
    """In-memory HTTP session stub for Trellix MVISION EDR endpoints."""

    def __init__(self, hosts: list[SingleJson]) -> None:
        self.hosts = hosts
        self.headers: dict[str, str] = {}
        self.verify: bool = False
        self.post_calls: list[tuple[str, SingleJson | None]] = []

    def get(self, url: str, params: SingleJson | None = None, auth: tuple[str, str] | None = None) -> FakeResponse:
        """Handle GET requests for OAuth token and hosts endpoints."""
        if url == LOGIN_API_ROOT:
            return FakeResponse({"access_token": "fake-access-token"})
        if url.endswith("/ft/api/v2/ft/hosts"):
            return FakeResponse({"hosts": self.hosts, "total": len(self.hosts)})
        return FakeResponse({"error": f"Unexpected GET {url}"}, status_code=404)

    def post(self, url: str, json: SingleJson | None = None) -> FakeResponse:
        """Handle POST requests for remediation host actions."""
        self.post_calls.append((url, json))
        if url.endswith("/remediation/api/v1/actions/hosts-actions"):
            return FakeResponse({"id": 101, "status": "IN_PROGRESS", "location": "/actions/101"})
        return FakeResponse({"error": f"Unexpected POST {url}"}, status_code=404)

    def request(
        self,
        method: str,
        url: str,
        params: SingleJson | None = None,
        json: SingleJson | None = None,
    ) -> FakeResponse:
        """Dispatch generic requests used by pagination helpers."""
        if method.upper() == "GET":
            return self.get(url, params=params)
        if method.upper() == "POST":
            return self.post(url, json=json)
        return FakeResponse({"error": f"Unexpected {method} {url}"}, status_code=405)


if TYPE_CHECKING:
    HarnessFactory = Callable[
        [list[SingleJson], list[DomainEntityInfo], SingleJson | None],
        tuple[ActionOutput, FakeSession],
    ]


def make_entity(identifier: str, entity_type: str) -> DomainEntityInfo:
    """Create a synthetic SOAR entity for black-box action tests."""
    return DomainEntityInfo(
        identifier=identifier,
        creation_time=0,
        modification_time=0,
        case_identifier="case-1",
        alert_identifier="alert-1",
        entity_type=entity_type,
        is_internal=True,
        is_suspicious=False,
        is_artifact=False,
        is_enriched=False,
        is_vulnerable=False,
        is_pivot=False,
        additional_properties={},
    )


def _build_mock_siemplify(
    entities: list[DomainEntityInfo],
    action_params: SingleJson | None,
    output: ActionOutput,
) -> MagicMock:
    """Build a mock SiemplifyAction wired to record outputs into ``output``."""
    mock_siemplify = MagicMock()
    mock_siemplify.LOGGER = logging.getLogger("test_mcafee_mvision_edr")
    mock_siemplify.target_entities = entities
    mock_siemplify.parameters = action_params or {}
    mock_siemplify.get_configuration.return_value = {
        "API Root": API_ROOT,
        "Login API Root": LOGIN_API_ROOT,
        "Username": "",
        "Password": "",
        "Client ID": "test-client-id",
        "Client Secret": "test-client-secret",
        "Verify SSL": "False",
    }

    def _capture_end(output_message: str, result_value: object, status: int) -> None:
        output.output_message = output_message
        output.result_value = result_value
        output.status = status

    def _capture_update_entities(updated: list[DomainEntityInfo]) -> None:
        output.updated_entities = list(updated)

    def _capture_json(result_json: object) -> None:
        output.json_result = result_json

    def _capture_table(entity_identifier: str, table: object) -> None:
        output.entity_tables[entity_identifier] = table

    mock_siemplify.end.side_effect = _capture_end
    mock_siemplify.update_entities.side_effect = _capture_update_entities
    mock_siemplify.result.add_result_json.side_effect = _capture_json
    mock_siemplify.result.add_entity_table.side_effect = _capture_table
    return mock_siemplify


@pytest.fixture
def action_harness(monkeypatch: pytest.MonkeyPatch) -> HarnessFactory:
    """Build an isolated black-box runner mocking only SDK and HTTP boundaries."""

    def _setup(
        hosts: list[SingleJson],
        entities: list[DomainEntityInfo],
        action_params: SingleJson | None = None,
    ) -> tuple[ActionOutput, FakeSession]:
        output = ActionOutput()
        session = FakeSession(hosts=hosts)
        monkeypatch.setattr(McAfeeMvisionEDRManager.requests, "session", lambda: session)

        mock_siemplify = _build_mock_siemplify(entities, action_params, output)
        for module in ACTION_MODULES:
            monkeypatch.setattr(module, "SiemplifyAction", MagicMock(return_value=mock_siemplify))

        return output, session

    return _setup
