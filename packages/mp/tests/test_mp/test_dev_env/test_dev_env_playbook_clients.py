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

from unittest import mock

import pytest
import requests

from mp.dev_env import api as legacy_api
from mp.dev_env import chronicle_api


def _mock_response(json_body: object = None, content: bytes = b"") -> mock.MagicMock:
    resp: mock.MagicMock = mock.MagicMock(spec=requests.Response)
    resp.status_code = 200
    resp.headers = {"Content-Type": "application/json"}
    resp.json.return_value = json_body
    resp.content = content
    resp.raise_for_status.return_value = None
    return resp


def test_legacy_backend_api_playbook_and_staging_methods() -> None:
    client = legacy_api.BackendAPI(api_root="https://soar.example.com", api_key="test-key")
    calls: list[tuple[str, str, dict[str, object]]] = []

    def fake_request(method: str, url: str, **kwargs: object) -> mock.MagicMock:
        calls.append((method, url, kwargs))
        if "ExportPackage" in url:
            return _mock_response(content=b"PK-ZIP")
        if "GetWorkflowCategories" in url:
            return _mock_response(json_body=[{"id": 1, "name": "Default"}])
        if "AddOrUpdatePlaybookCategory" in url:
            return _mock_response(json_body={"id": 4, "name": "Staging"})
        if "GetWorkflowFullInfoByIdentifier" in url:
            return _mock_response(json_body={"id": 10, "identifier": "pb-1"})
        if "SaveWorkflowDefinitions" in url:
            return _mock_response(json_body={"id": 10, "identifier": "pb-1"})
        return _mock_response(json_body={})

    with mock.patch.object(client.session, "request", side_effect=fake_request):
        assert client.download_integration("ServiceNow", is_staging=True) == b"PK-ZIP"
        assert client.list_playbook_categories() == [{"id": 1, "name": "Default"}]
        assert client.create_playbook_category("Staging") == {"id": 4, "name": "Staging"}
        client.move_playbooks_to_category(4, [])
        client.move_playbooks_to_category(4, ["pb-1"])
        assert client.get_playbook_full_info("pb-1")["identifier"] == "pb-1"
        assert client.save_playbook_definition({"id": 10, "identifier": "pb-1"})["id"] == 10
        client.delete_playbooks([])
        client.delete_playbooks(["pb-tmp"])

    assert any("ExportPackage/ServiceNow?format=camel&isStaging=true" in url for _, url, _ in calls)
    assert sum(1 for _, url, _ in calls if "MoveDefinitionsToCategory" in url) == 1
    assert sum(1 for _, url, _ in calls if "DeleteWorkflows" in url) == 1


def test_chronicle_client_playbook_category_and_staging_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    real_session = requests.Session()
    monkeypatch.setattr("google.auth.default", lambda scopes=None: (mock.MagicMock(), "p"))
    monkeypatch.setattr(chronicle_api, "AuthorizedSession", lambda _creds: real_session)
    client = chronicle_api.ChronicleClient("p", "us", "i")

    calls: list[tuple[str, str, dict[str, object]]] = []

    def fake_request(method: str, url: str, **kwargs: object) -> mock.MagicMock:
        calls.append((method, url, kwargs))
        if "legacyGetWorkflowCategories" in url:
            return _mock_response(json_body={"payload": [{"id": "7", "name": "Staging"}, {"id": True, "name": "Bad"}]})
        if "legacyAddOrUpdatePlaybookCategory" in url:
            return _mock_response(json_body={"id": "8", "name": "New Folder"})
        if "legacyGetWorkflowFullInfoByIdentifier" in url:
            return _mock_response(json_body={"id": "55", "identifier": "pb-1"})
        if "legacySaveWorkflowDefinitions" in url:
            return _mock_response(json_body={"id": "55", "identifier": "pb-1"})
        return _mock_response(json_body={})

    with mock.patch.object(real_session, "request", side_effect=fake_request):
        cats = client.list_playbook_categories()
        assert cats[0] == {"id": 7, "name": "Staging"}
        assert cats[1] == {"id": True, "name": "Bad"}
        assert client.create_playbook_category("New Folder") == {"id": 8, "name": "New Folder"}
        client.move_playbooks_to_category(8, [])
        client.move_playbooks_to_category(8, ["pb-1"])
        assert client.get_playbook_full_info("pb-1")["identifier"] == "pb-1"
        assert client.save_playbook_definition({"id": "55"})["id"] == "55"
        client.delete_playbooks([])
        client.delete_playbooks(["pb-tmp"])

    assert sum(1 for _, url, _ in calls if "legacyMoveDefinitionsToCategory" in url) == 1
    assert sum(1 for _, url, _ in calls if "legacyDeleteWorkflows" in url) == 1

    with mock.patch.object(real_session, "request", return_value=_mock_response(json_body={"payload": None})):
        assert client.list_playbook_categories() == []


def test_chronicle_resolve_integration_prefers_prod_and_falls_back_to_staging(monkeypatch: pytest.MonkeyPatch) -> None:
    real_session = requests.Session()
    monkeypatch.setattr("google.auth.default", lambda scopes=None: (mock.MagicMock(), "p"))
    monkeypatch.setattr(chronicle_api, "AuthorizedSession", lambda _creds: real_session)
    client = chronicle_api.ChronicleClient("p", "us", "i")

    monkeypatch.setattr(
        client,
        "list_integrations",
        lambda: [
            chronicle_api.Integration(
                name="projects/p/locations/us/instances/i/integrations/Websense__uuid",
                identifier="Websense__uuid",
                production_identifier="Websense",
                display_name="Websense",
                staging=True,
            ),
            chronicle_api.Integration(
                name="projects/p/locations/us/instances/i/integrations/Websense",
                identifier="Websense",
                display_name="Websense",
                staging=False,
            ),
            chronicle_api.Integration(
                name="projects/p/locations/us/instances/i/integrations/OnlyStaged__uuid",
                identifier="OnlyStaged__uuid",
                production_identifier="OnlyStaged",
                display_name="Only Staged",
                staging=True,
            ),
        ],
    )
    assert client._resolve_integration_name("Websense") == (  # ruff:ignore[private-member-access]
        "projects/p/locations/us/instances/i/integrations/Websense"
    )
    assert client._resolve_integration_name("Websense", is_staging=True) == (  # ruff:ignore[private-member-access]
        "projects/p/locations/us/instances/i/integrations/Websense__uuid"
    )
    assert client._resolve_integration_name("OnlyStaged") == (  # ruff:ignore[private-member-access]
        "projects/p/locations/us/instances/i/integrations/OnlyStaged__uuid"
    )


def test_delete_playbooks_raises_on_http_200_per_item_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    legacy_client = legacy_api.BackendAPI(api_root="https://soar.example.com", api_key="test-key")
    with (
        mock.patch.object(
            legacy_client.session,
            "request",
            return_value=_mock_response(
                json_body=[{"identifier": "blk-1", "status": 2, "failed": True, "errorMessage": "Block is attached"}]
            ),
        ),
        pytest.raises(RuntimeError, match=r"blk-1.*Block is attached"),
    ):
        legacy_client.delete_playbooks(["blk-1"])

    real_session = requests.Session()
    monkeypatch.setattr("google.auth.default", lambda scopes=None: (mock.MagicMock(), "p"))
    monkeypatch.setattr(chronicle_api, "AuthorizedSession", lambda _creds: real_session)
    client_1p = chronicle_api.ChronicleClient("p", "us", "i")
    with (
        mock.patch.object(
            real_session,
            "request",
            return_value=_mock_response(
                json_body={"results": [{"identifier": "blk-2", "status": "ATTACHED", "failed": False}]}
            ),
        ),
        pytest.raises(RuntimeError, match=r"blk-2.*ATTACHED"),
    ):
        client_1p.delete_playbooks(["blk-2"])
