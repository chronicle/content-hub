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

import io
import json
import zipfile
from typing import TYPE_CHECKING
from unittest import mock

import pytest
import requests
import typer
import yaml

from mp.dev_env import api as legacy_api
from mp.dev_env import chronicle_api
from mp.dev_env.internal_integrations import (
    collect_internal_integration_identifiers,
    extract_integration_identifier_from_zip,
    is_internal_integration_metadata,
    is_internal_integration_source,
    is_internal_integration_zip,
    is_internal_integration_zip_bytes,
)
from mp.dev_env.sub_commands.integration import pull as integration_pull
from mp.dev_env.sub_commands.integration import push as integration_push

if TYPE_CHECKING:
    from pathlib import Path

    from mp.core.custom_types import SingleJson


def _make_integration_zip_bytes(
    identifier: str,
    def_payload: SingleJson,
    *,
    filename: str | None = None,
) -> bytes:
    buf: io.BytesIO = io.BytesIO()
    entry_name: str = filename or f"Integration-{identifier}.def"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(entry_name, json.dumps(def_payload))
    return buf.getvalue()


def _write_integration_zip(
    path: Path,
    identifier: str,
    def_payload: SingleJson,
    *,
    filename: str | None = None,
) -> Path:
    path.write_bytes(_make_integration_zip_bytes(identifier, def_payload, filename=filename))
    return path


def _fake_response(
    *,
    json_body: object = None,
    content: bytes = b"",
    content_type: str = "application/json",
    status_code: int = 200,
) -> mock.MagicMock:
    resp: mock.MagicMock = mock.MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.ok = status_code < 400
    resp.headers = {"Content-Type": content_type}
    resp.content = content
    resp.json.return_value = json_body
    resp.text = ""
    if status_code >= 400:
        resp.raise_for_status.side_effect = requests.exceptions.HTTPError(response=resp)
    else:
        resp.raise_for_status.return_value = None
    return resp


def _make_chronicle_client(
    monkeypatch: pytest.MonkeyPatch,
    session: mock.MagicMock,
) -> chronicle_api.ChronicleClient:
    monkeypatch.setattr("google.auth.default", lambda scopes=None: (mock.MagicMock(), "proj"))
    monkeypatch.setattr(chronicle_api, "AuthorizedSession", lambda credentials: session)
    return chronicle_api.ChronicleClient(project="my-proj", location="us", instance="iid-123")


@pytest.mark.parametrize(
    ("metadata", "expected"),
    [
        ({"Internal": True}, True),
        ({"internal": True}, True),
        (
            {
                "FeatureTags": {
                    "IntegrationVisibilityProperties": [
                        {"Kind": "Internal", "Value": "alwaysInvisible"},
                    ]
                }
            },
            True,
        ),
        (
            {
                "feature_tags": {
                    "integration_visibility_properties": [
                        {"kind": "Internal", "value": "alwaysInvisible"},
                    ]
                }
            },
            True,
        ),
        (
            {
                "FeatureTags": {
                    "IntegrationVisibilityProperties": [
                        {"Kind": "Internal", "Value": "customValue"},
                    ]
                }
            },
            True,
        ),
        (
            {
                "FeatureTags": {
                    "IntegrationVisibilityProperties": [
                        {"Kind": "SystemMode", "Value": "Nexus"},
                    ]
                }
            },
            False,
        ),
        (
            {
                "FeatureTags": {
                    "IntegrationVisibilityProperties": [
                        {"Kind": "FeatureFlag", "Value": "featEnableFederationSecondary"},
                    ]
                }
            },
            False,
        ),
        ({"Internal": False, "internal": False}, False),
        ({"internal": "true"}, False),
        ({}, False),
    ],
)
def test_is_internal_integration_metadata(metadata: SingleJson, expected: bool) -> None:
    assert is_internal_integration_metadata(metadata) is expected


def test_is_internal_integration_source_checks_yaml_and_def(tmp_path: Path) -> None:
    internal_yaml_dir: Path = tmp_path / "google_secops_ai_agents"
    internal_yaml_dir.mkdir()
    (internal_yaml_dir / "definition.yaml").write_text(
        yaml.safe_dump({
            "identifier": "GoogleSecOpsAiAgents",
            "feature_tags": {
                "integration_visibility_properties": [
                    {"kind": "Internal", "value": "alwaysInvisible"},
                ]
            },
        }),
        encoding="utf-8",
    )
    assert is_internal_integration_source(internal_yaml_dir) is True

    internal_flag_dir: Path = tmp_path / "internal_flag_only"
    internal_flag_dir.mkdir()
    (internal_flag_dir / "definition.yaml").write_text(
        yaml.safe_dump({"identifier": "VertexAiAgents", "internal": True}),
        encoding="utf-8",
    )
    assert is_internal_integration_source(internal_flag_dir) is True

    scc_dir: Path = tmp_path / "scc_enterprise"
    scc_dir.mkdir()
    (scc_dir / "definition.yaml").write_text(
        yaml.safe_dump({
            "identifier": "SCCEnterprise",
            "feature_tags": {
                "integration_visibility_properties": [
                    {"kind": "SystemMode", "value": "Nexus"},
                ]
            },
        }),
        encoding="utf-8",
    )
    assert is_internal_integration_source(scc_dir) is False

    built_internal_dir: Path = tmp_path / "built_internal"
    built_internal_dir.mkdir()
    (built_internal_dir / "Integration-GoogleSecOpsAiAgents.def").write_text(
        json.dumps({"Identifier": "GoogleSecOpsAiAgents", "Internal": True}),
        encoding="utf-8",
    )
    assert is_internal_integration_source(built_internal_dir) is True


def test_zip_internal_detection_and_identifier_extraction(tmp_path: Path) -> None:
    internal_zip: Path = _write_integration_zip(
        tmp_path / "internal.zip",
        "GoogleSecOpsAiAgents",
        {"Identifier": "GoogleSecOpsAiAgents", "Internal": True},
    )
    assert is_internal_integration_zip(internal_zip) is True
    assert is_internal_integration_zip_bytes(internal_zip.read_bytes()) is True
    assert extract_integration_identifier_from_zip(internal_zip) == "GoogleSecOpsAiAgents"

    internal_1p_json_zip: Path = _write_integration_zip(
        tmp_path / "internal_1p.zip",
        "VertexAiAgents",
        {"Identifier": "VertexAiAgents", "Internal": True},
        filename="Integration-VertexAiAgents.json",
    )
    assert is_internal_integration_zip(internal_1p_json_zip) is True
    assert extract_integration_identifier_from_zip(internal_1p_json_zip) == "VertexAiAgents"

    normal_zip: Path = _write_integration_zip(
        tmp_path / "normal.zip",
        "SCCEnterprise",
        {
            "Identifier": "SCCEnterprise",
            "Internal": False,
            "FeatureTags": {
                "IntegrationVisibilityProperties": [{"Kind": "SystemMode", "Value": "Nexus"}],
            },
        },
    )
    assert is_internal_integration_zip(normal_zip) is False
    assert is_internal_integration_zip_bytes(normal_zip.read_bytes()) is False
    assert extract_integration_identifier_from_zip(normal_zip) == "SCCEnterprise"

    dummy_file: Path = tmp_path / "dummy.zip"
    dummy_file.write_bytes(b"PKdummy")
    assert is_internal_integration_zip(dummy_file) is False
    assert is_internal_integration_zip_bytes(b"PKdummy") is False
    assert extract_integration_identifier_from_zip(dummy_file) is None


def test_collect_internal_integration_identifiers_includes_staged_copies() -> None:
    records: list[SingleJson] = [
        {
            "name": "projects/p/locations/l/instances/i/integrations/GoogleSecOpsAiAgents",
            "identifier": "GoogleSecOpsAiAgents",
            "displayName": "Google SecOps AI Agents",
            "internal": True,
        },
        {
            "name": "projects/p/locations/l/instances/i/integrations/GoogleSecOpsAiAgents__staging1",
            "identifier": "GoogleSecOpsAiAgents__staging1",
            "productionIdentifier": "GoogleSecOpsAiAgents",
            "displayName": "Google SecOps AI Agents",
            "internal": False,
            "staging": True,
        },
        {
            "name": "projects/p/locations/l/instances/i/integrations/VirusTotal",
            "identifier": "VirusTotal",
            "displayName": "VirusTotal",
            "internal": False,
        },
    ]

    ids_no_display: frozenset[str] = collect_internal_integration_identifiers(records, include_display_name=False)
    assert "googlesecopsaiagents" in ids_no_display
    assert "googlesecopsaiagents__staging1" in ids_no_display
    assert "google secops ai agents" not in ids_no_display
    assert "virustotal" not in ids_no_display

    ids_with_display: frozenset[str] = collect_internal_integration_identifiers(records, include_display_name=True)
    assert "google secops ai agents" in ids_with_display


@pytest.mark.parametrize(
    ("query", "is_staging"),
    [
        ("GoogleSecOpsAiAgents", False),
        ("Google SecOps AI Agents", False),
        ("GoogleSecOpsAiAgents", True),
    ],
)
def test_chronicle_client_blocks_pulling_internal_integration(
    monkeypatch: pytest.MonkeyPatch,
    query: str,
    is_staging: bool,
) -> None:
    session: mock.MagicMock = mock.MagicMock()
    session.get.return_value = _fake_response(
        json_body={
            "integrations": [
                {
                    "name": "projects/my-proj/locations/us/instances/iid-123/integrations/GoogleSecOpsAiAgents",
                    "identifier": "GoogleSecOpsAiAgents",
                    "displayName": "Google SecOps AI Agents",
                    "internal": True,
                    "staging": False,
                },
                {
                    "name": "projects/my-proj/locations/us/instances/iid-123/integrations/GoogleSecOpsAiAgents__abc",
                    "identifier": "GoogleSecOpsAiAgents__abc",
                    "productionIdentifier": "GoogleSecOpsAiAgents",
                    "displayName": "Google SecOps AI Agents",
                    "internal": False,
                    "staging": True,
                },
            ]
        }
    )
    client: chronicle_api.ChronicleClient = _make_chronicle_client(monkeypatch, session)

    with pytest.raises(typer.Exit) as exc_info:
        client.download_integration(query, is_staging=is_staging)

    assert exc_info.value.exit_code == 1
    assert session.get.call_count == 1  # Only list_integrations called; :export never called


def test_chronicle_client_blocks_staging_pull_when_only_prod_internal_exists(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session: mock.MagicMock = mock.MagicMock()
    session.get.return_value = _fake_response(
        json_body={
            "integrations": [
                {
                    "name": "projects/my-proj/locations/us/instances/iid-123/integrations/GoogleSecOpsAiAgents",
                    "identifier": "GoogleSecOpsAiAgents",
                    "displayName": "Google SecOps AI Agents",
                    "internal": True,
                    "staging": False,
                },
            ]
        }
    )
    client: chronicle_api.ChronicleClient = _make_chronicle_client(monkeypatch, session)

    with pytest.raises(typer.Exit) as exc_info:
        client.download_integration("GoogleSecOpsAiAgents", is_staging=True)

    assert exc_info.value.exit_code == 1
    assert session.get.call_count == 1


def test_chronicle_client_blocks_pull_when_zip_marks_internal(monkeypatch: pytest.MonkeyPatch) -> None:
    session: mock.MagicMock = mock.MagicMock()
    list_resp: mock.MagicMock = _fake_response(
        json_body={
            "integrations": [
                {
                    "name": "projects/my-proj/locations/us/instances/iid-123/integrations/GoogleSecOpsAiAgents",
                    "identifier": "GoogleSecOpsAiAgents",
                }
            ]
        }
    )
    internal_zip_bytes: bytes = _make_integration_zip_bytes(
        "GoogleSecOpsAiAgents",
        {"Identifier": "GoogleSecOpsAiAgents", "Internal": True},
        filename="Integration-GoogleSecOpsAiAgents.json",
    )
    export_resp: mock.MagicMock = _fake_response(content=internal_zip_bytes, content_type="application/zip")
    session.get.side_effect = [list_resp, export_resp]
    client: chronicle_api.ChronicleClient = _make_chronicle_client(monkeypatch, session)

    with pytest.raises(typer.Exit) as exc_info:
        client.download_integration("GoogleSecOpsAiAgents")

    assert exc_info.value.exit_code == 1


def test_legacy_backend_api_blocks_pulling_internal_integration_before_export() -> None:
    client = legacy_api.BackendAPI(api_root="https://soar.example.com", api_key="test-key")
    called_urls: list[str] = []

    def fake_get(url: str, **_kwargs: object) -> mock.MagicMock:
        called_urls.append(url)
        return _fake_response(
            json_body={
                "integrations": [
                    {
                        "identifier": "GoogleSecOpsAiAgents",
                        "displayName": "Google SecOps AI Agents",
                        "internal": True,
                    }
                ]
            }
        )

    with (
        mock.patch.object(client.session, "get", side_effect=fake_get),
        pytest.raises(typer.Exit) as exc_info,
    ):
        client.download_integration("GoogleSecOpsAiAgents")

    assert exc_info.value.exit_code == 1
    assert all("ExportPackage" not in url for url in called_urls)


def test_legacy_backend_api_blocks_internal_zip_even_when_list_endpoint_fails() -> None:
    client = legacy_api.BackendAPI(api_root="https://soar.example.com", api_key="test-key")
    internal_zip_bytes: bytes = _make_integration_zip_bytes(
        "GoogleSecOpsAiAgents",
        {
            "Identifier": "GoogleSecOpsAiAgents",
            "FeatureTags": {
                "IntegrationVisibilityProperties": [{"Kind": "Internal", "Value": "alwaysInvisible"}],
            },
        },
    )

    def fake_get(url: str, **_kwargs: object) -> mock.MagicMock:
        if "/api/1p/external/v1/integrations" in url:
            return _fake_response(status_code=404)
        return _fake_response(content=internal_zip_bytes, content_type="application/zip")

    with (
        mock.patch.object(client.session, "get", side_effect=fake_get),
        pytest.raises(typer.Exit) as exc_info,
    ):
        client.download_integration("GoogleSecOpsAiAgents")

    assert exc_info.value.exit_code == 1


def test_legacy_backend_api_allows_normal_integration_when_list_endpoint_fails() -> None:
    client = legacy_api.BackendAPI(api_root="https://soar.example.com", api_key="test-key")
    normal_zip_bytes: bytes = _make_integration_zip_bytes(
        "VirusTotal",
        {"Identifier": "VirusTotal", "Internal": False},
    )

    def fake_get(url: str, **_kwargs: object) -> mock.MagicMock:
        if "/api/1p/external/v1/integrations" in url:
            return _fake_response(status_code=404)
        return _fake_response(content=normal_zip_bytes, content_type="application/zip")

    with mock.patch.object(client.session, "get", side_effect=fake_get):
        result: bytes = client.download_integration("VirusTotal")

    assert result == normal_zip_bytes


def test_pull_integration_cli_leaves_no_files_when_blocked_with_keep_zip(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    dst: Path = tmp_path / "downloads"
    fake_client: mock.MagicMock = mock.MagicMock()
    fake_client.download_integration.side_effect = typer.Exit(1)
    monkeypatch.setattr(integration_pull, "load_dev_env_config", dict)
    monkeypatch.setattr(integration_pull, "get_backend_api", lambda _cfg: fake_client)

    with pytest.raises(typer.Exit) as exc_info:
        integration_pull.pull_integration("GoogleSecOpsAiAgents", dst=dst, keep_zip=True)

    assert exc_info.value.exit_code == 1
    assert list(dst.iterdir()) == []


def test_push_integration_blocks_internal_source_before_build(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    src_root: Path = tmp_path / "src"
    int_dir: Path = src_root / "google_secops_ai_agents"
    int_dir.mkdir(parents=True)
    (int_dir / "definition.yaml").write_text(
        yaml.safe_dump({
            "identifier": "GoogleSecOpsAiAgents",
            "feature_tags": {
                "integration_visibility_properties": [
                    {"kind": "Internal", "value": "alwaysInvisible"},
                ]
            },
        }),
        encoding="utf-8",
    )

    mock_build: mock.MagicMock = mock.MagicMock()
    monkeypatch.setattr(integration_push.utils, "build_integration", mock_build)

    with pytest.raises(typer.Exit) as exc_info:
        integration_push.push_integration("google_secops_ai_agents", src=src_root)

    assert exc_info.value.exit_code == 1
    mock_build.assert_not_called()


def test_push_zip_to_soar_blocks_internal_zip_and_remote_internal_target(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # 1. ZIP itself marks internal -> rejected without calling backend
    internal_zip: Path = _write_integration_zip(
        tmp_path / "GoogleSecOpsAiAgents.zip",
        "GoogleSecOpsAiAgents",
        {"Identifier": "GoogleSecOpsAiAgents", "Internal": True},
    )
    mock_get_api: mock.MagicMock = mock.MagicMock()
    monkeypatch.setattr(integration_push, "load_dev_env_config", dict)
    monkeypatch.setattr(integration_push, "get_backend_api", mock_get_api)

    with pytest.raises(typer.Exit) as exc_info:
        integration_push._push_zip_to_soar(internal_zip, is_staging=False)  # ruff:ignore[private-member-access]
    assert exc_info.value.exit_code == 1
    mock_get_api.assert_not_called()

    # 2. Local ZIP has internal flags stripped, but remote tenant reports it as internal
    stripped_zip: Path = _write_integration_zip(
        tmp_path / "Stripped.zip",
        "GoogleSecOpsAiAgents",
        {"Identifier": "GoogleSecOpsAiAgents", "IsCustom": True},
    )
    fake_client: mock.MagicMock = mock.MagicMock()
    fake_client.get_internal_integration_identifiers.return_value = frozenset({"googlesecopsaiagents"})
    monkeypatch.setattr(integration_push, "get_backend_api", lambda _cfg: fake_client)

    with pytest.raises(typer.Exit) as exc_info:
        integration_push._push_zip_to_soar(stripped_zip, is_staging=True)  # ruff:ignore[private-member-access]
    assert exc_info.value.exit_code == 1
    fake_client.get_integration_details.assert_not_called()
    fake_client.upload_integration.assert_not_called()


def test_upload_integration_direct_call_blocks_internal_zip(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    internal_zip: Path = _write_integration_zip(
        tmp_path / "VertexAiAgents.zip",
        "VertexAiAgents",
        {"Identifier": "VertexAiAgents", "Internal": True},
    )

    session: mock.MagicMock = mock.MagicMock()
    c_client: chronicle_api.ChronicleClient = _make_chronicle_client(monkeypatch, session)
    with pytest.raises(typer.Exit) as exc_info:
        c_client.upload_integration(internal_zip, "VertexAiAgents")
    assert exc_info.value.exit_code == 1
    session.post.assert_not_called()

    l_client = legacy_api.BackendAPI(api_root="https://soar.example.com", api_key="test-key")
    with (
        mock.patch.object(l_client.session, "post") as mock_post,
        pytest.raises(typer.Exit) as exc_info,
    ):
        l_client.upload_integration(internal_zip, "VertexAiAgents")
    assert exc_info.value.exit_code == 1
    mock_post.assert_not_called()


def test_push_custom_integrations_blocks_internal_and_uploads_normal(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    internal_zip: Path = _write_integration_zip(
        tmp_path / "GoogleSecOpsAiAgents.zip",
        "GoogleSecOpsAiAgents",
        {"Identifier": "GoogleSecOpsAiAgents"},
    )
    normal_zip: Path = _write_integration_zip(
        tmp_path / "CustomTool.zip",
        "CustomTool",
        {"Identifier": "CustomTool", "IsCustom": True},
    )

    fake_client: mock.MagicMock = mock.MagicMock()
    fake_client.get_internal_integration_identifiers.return_value = frozenset({"googlesecopsaiagents"})
    fake_client.get_integration_details.return_value = {"identifier": "CustomTool"}
    monkeypatch.setattr(integration_push, "load_dev_env_config", dict)
    monkeypatch.setattr(integration_push, "get_backend_api", lambda _cfg: fake_client)

    with pytest.raises(typer.Exit) as exc_info:
        integration_push._push_custom_integrations([internal_zip, normal_zip])  # ruff:ignore[private-member-access]

    assert exc_info.value.exit_code == 1
    fake_client.get_internal_integration_identifiers.assert_called_once()
    fake_client.upload_integration.assert_called_once_with(normal_zip, "CustomTool")
    assert not internal_zip.exists()
    assert not normal_zip.exists()


def test_chronicle_client_detects_internal_via_feature_tags_without_internal_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session: mock.MagicMock = mock.MagicMock()
    session.get.return_value = _fake_response(
        json_body={
            "integrations": [
                {
                    "name": "projects/my-proj/locations/us/instances/iid-123/integrations/HiddenAgent",
                    "identifier": "HiddenAgent",
                    "displayName": "Hidden Agent",
                    "internal": False,
                    "featureTags": {
                        "integrationVisibilityProperties": [
                            {"kind": "Internal", "value": "alwaysInvisible"},
                        ]
                    },
                }
            ]
        }
    )
    client: chronicle_api.ChronicleClient = _make_chronicle_client(monkeypatch, session)

    assert "hiddenagent" in client.get_internal_integration_identifiers()

    with pytest.raises(typer.Exit) as exc_info:
        client.download_integration("HiddenAgent")

    assert exc_info.value.exit_code == 1


def test_push_blocks_when_details_response_marks_internal_metadata(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    stripped_zip: Path = _write_integration_zip(
        tmp_path / "HiddenAgent.zip",
        "HiddenAgent",
        {"Identifier": "HiddenAgent", "IsCustom": True},
    )
    fake_client: mock.MagicMock = mock.MagicMock()
    fake_client.get_internal_integration_identifiers.return_value = frozenset()
    fake_client.get_integration_details.return_value = {
        "identifier": "HiddenAgent",
        "Internal": True,
    }
    monkeypatch.setattr(integration_push, "load_dev_env_config", dict)
    monkeypatch.setattr(integration_push, "get_backend_api", lambda _cfg: fake_client)

    with pytest.raises(typer.Exit) as exc_info:
        integration_push._push_zip_to_soar(stripped_zip, is_staging=False)  # ruff:ignore[private-member-access]

    assert exc_info.value.exit_code == 1
    fake_client.upload_integration.assert_not_called()

    err: str | None = integration_push._upload_custom_integration_zip(  # ruff:ignore[private-member-access]
        fake_client,
        stripped_zip,
        frozenset(),
    )
    assert err is not None
    assert "HiddenAgent" in err
    fake_client.upload_integration.assert_not_called()


def test_utf8_bom_files_detected_in_source_and_zip(tmp_path: Path) -> None:
    bom_dir: Path = tmp_path / "bom_internal"
    bom_dir.mkdir()
    (bom_dir / "Integration-BomAgent.def").write_bytes(
        json.dumps({"Identifier": "BomAgent", "Internal": True}).encode("utf-8-sig")
    )
    assert is_internal_integration_source(bom_dir) is True

    bom_zip: Path = tmp_path / "BomAgent.zip"
    with zipfile.ZipFile(bom_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "Integration-BomAgent.def",
            json.dumps({"Identifier": "BomAgent", "Internal": True}).encode("utf-8-sig"),
        )
    assert is_internal_integration_zip(bom_zip) is True
    assert extract_integration_identifier_from_zip(bom_zip) == "BomAgent"
