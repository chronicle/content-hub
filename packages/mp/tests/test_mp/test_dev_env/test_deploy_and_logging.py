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
import shutil
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest import mock

import pytest
import requests
import typer
import yaml
from rich.logging import RichHandler
from typer.testing import CliRunner

import mp.core.config
import mp.core.constants
import mp.core.file_utils
import mp.core.logger.setup
import mp.main
from mp.core.logger.setup import setup_logging
from mp.dev_env import local_resolution
from mp.dev_env import utils as dev_env_utils
from mp.dev_env.errors import (
    AuthFailedError,
    BuildFailedError,
    DevEnvError,
    IntegrationNotFoundError,
    NotLoggedInError,
    UploadFailedError,
)
from mp.dev_env.interfaces import DevEnvClient
from mp.dev_env.models import DeployedIntegration
from mp.dev_env.sub_commands.integration import push as push_module
from mp.dev_env.sub_commands.push import push_app

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson

IDENTIFIER: str = "MockIntegration"
INTEGRATION: str = "mock_integration"
REPO_INTEGRATIONS_ROOT: Path = Path(__file__).resolve().parents[5] / "content" / mp.core.constants.INTEGRATIONS_DIR_NAME
EXPECTED_MIN_REPO_INTEGRATIONS: int = 340


def _root_rich_handler() -> RichHandler:
    handlers: list[RichHandler] = [h for h in logging.getLogger().handlers if isinstance(h, RichHandler)]
    assert len(handlers) == 1
    return handlers[0]


class _FakeBuildEnv:
    """Patches the build/zip helpers used by `deploy_integration` with deterministic fakes."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        self.repo: Path = tmp_path / "repo_integrations"
        self.source_dir: Path = self.repo / "third_party" / "community" / INTEGRATION
        self.source_dir.mkdir(parents=True)
        (self.source_dir / mp.core.constants.DEFINITION_FILE).write_text(f"identifier: {IDENTIFIER}\n", "utf-8")
        self.built_dir: Path = tmp_path / "out" / IDENTIFIER
        self.built_dir.mkdir(parents=True)
        self.zip_path: Path = tmp_path / "out" / f"{IDENTIFIER}.zip"
        self.build_error: BaseException | None = None
        self.build_calls: list[tuple[str, Path | None, bool]] = []

        monkeypatch.setattr(mp.core.file_utils, "create_or_get_integrations_dir", lambda: self.repo)
        monkeypatch.setattr(push_module.utils, "get_integration_identifier", lambda _path: IDENTIFIER)
        monkeypatch.setattr(push_module.utils, "build_integration", self._build_integration)
        monkeypatch.setattr(push_module.utils, "find_built_integration_dir", lambda *_a, **_k: self.built_dir)
        monkeypatch.setattr(push_module, "minor_version_bump", lambda *_a, **_k: None)
        monkeypatch.setattr(push_module.utils, "zip_integration_dir", self._zip_integration_dir)

    @property
    def source_missing(self) -> bool:
        return not self.source_dir.exists()

    @source_missing.setter
    def source_missing(self, missing: bool) -> None:
        hidden: Path = self.repo / f".hidden_{INTEGRATION}"
        if missing and self.source_dir.exists():
            self.source_dir.rename(hidden)
        elif not missing and hidden.exists():
            hidden.rename(self.source_dir)

    def _build_integration(self, integration: str, src: Path | None = None, *, custom: bool = False) -> None:
        self.build_calls.append((integration, src, custom))
        # Mirror what `mp build integration --quiet` persists to the shared runtime config.
        mp.core.config.RuntimeParams(quiet=True, verbose=False).set_in_config()
        mp.core.config.clear_custom_src()
        if self.build_error is not None:
            raise self.build_error

    def _zip_integration_dir(self, integration_dir: Path, *, custom: bool = False) -> Path:
        self.zip_path.write_bytes(b"PK")
        return self.zip_path


def _fake_client(*, upload_error: Exception | None = None) -> mock.MagicMock:
    client: mock.MagicMock = mock.create_autospec(DevEnvClient, instance=True)
    client.get_integration_details.return_value = {"identifier": IDENTIFIER}
    if upload_error is not None:
        client.upload_integration.side_effect = upload_error
    else:
        client.upload_integration.return_value = {"status": "ok"}
    return client


def test_setup_logging_and_global_options_route_to_stderr_when_json_in_argv(
    monkeypatch: pytest.MonkeyPatch,
    restore_logging_and_config: None,
) -> None:
    monkeypatch.setattr(mp.core.logger.setup, "_configure_queue_logging", lambda _root: None)

    setup_logging(stderr=True)
    assert _root_rich_handler().console.stderr is True

    setup_logging()
    assert _root_rich_handler().console.stderr is False

    started: list[str | None] = []
    registered: list[Any] = []

    class _Checker:
        def start_background_check(self, current_version: str | None) -> None:
            started.append(current_version)

        def print_warning_if_needed(self) -> None:
            """Never called in this test."""

    monkeypatch.setattr(mp.main, "UpdateChecker", _Checker)
    monkeypatch.setattr(mp.main.atexit, "register", registered.append)
    monkeypatch.setattr(sys, "argv", ["mp", "execute", "ping", INTEGRATION, "--json"])

    mp.main.global_options(verbose=False, quiet=False)

    assert _root_rich_handler().console.stderr is True
    assert len(started) == 1
    assert len(registered) == 1

    monkeypatch.setattr(sys, "argv", ["mp", "push", "integration", INTEGRATION])
    mp.main.global_options(verbose=False, quiet=False)
    assert _root_rich_handler().console.stderr is False


def test_deploy_integration_restores_runtime_config_after_success_and_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    restore_logging_and_config: None,
) -> None:
    env: _FakeBuildEnv = _FakeBuildEnv(monkeypatch, tmp_path)
    custom_src: Path = tmp_path / "custom_src"
    custom_src.mkdir()
    mp.core.config.set_is_verbose(value=True)
    mp.core.config.set_is_quiet(value=False)
    mp.core.config.set_custom_src(custom_src)

    client: mock.MagicMock = _fake_client()
    with caplog.at_level(logging.DEBUG, logger=push_module.logger.name):
        deployed: DeployedIntegration = push_module.deploy_integration(INTEGRATION, client=client, is_staging=True)

    assert deployed == DeployedIntegration(identifier=IDENTIFIER, is_staging=True, built_dir=env.built_dir)
    (upload_record,) = [r for r in caplog.records if r.getMessage().startswith("Upload result")]
    assert upload_record.levelno == logging.DEBUG
    assert mp.core.config.is_verbose() is True
    assert mp.core.config.is_quiet() is False
    assert mp.core.config.get_custom_src() == custom_src.resolve()
    assert not env.zip_path.exists()

    env.build_error = typer.Exit(1)
    with pytest.raises(BuildFailedError):
        push_module.deploy_integration(INTEGRATION, client=client, is_staging=False)

    assert mp.core.config.is_verbose() is True
    assert mp.core.config.is_quiet() is False
    assert mp.core.config.get_custom_src() == custom_src.resolve()


def test_deploy_integration_and_auth_helpers_raise_typed_dev_env_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    restore_logging_and_config: None,
) -> None:
    monkeypatch.setattr(dev_env_utils, "CONFIG_PATH", tmp_path / "missing.json")
    with pytest.raises(NotLoggedInError, match="mp login"):
        dev_env_utils.load_dev_env_config_or_raise()

    failing_client: mock.MagicMock = mock.MagicMock()
    failing_client.login.side_effect = requests.HTTPError("401 Unauthorized")
    monkeypatch.setattr(dev_env_utils, "_build_client", lambda _mode, _config: failing_client)
    with pytest.raises(AuthFailedError, match="401 Unauthorized") as auth_error:
        dev_env_utils.get_backend_api_or_raise({"auth_mode": "gcp"})
    assert auth_error.value.code == "AUTH_FAILED"
    assert auth_error.value.exit_code == 1

    env: _FakeBuildEnv = _FakeBuildEnv(monkeypatch, tmp_path)

    env.source_missing = True
    with pytest.raises(IntegrationNotFoundError, match=INTEGRATION):
        push_module.deploy_integration(INTEGRATION, client=_fake_client(), is_staging=True)
    assert env.build_calls == []

    env.source_missing = False
    env.build_error = typer.Exit(1)
    with pytest.raises(BuildFailedError, match="Build failed"):
        push_module.deploy_integration(INTEGRATION, client=_fake_client(), is_staging=True)

    env.build_error = None
    client: mock.MagicMock = _fake_client(upload_error=requests.HTTPError("500 Server Error: boom"))
    with pytest.raises(UploadFailedError, match="500 Server Error: boom") as upload_error:
        push_module.deploy_integration(INTEGRATION, client=client, is_staging=True)
    assert isinstance(upload_error.value, DevEnvError)
    assert upload_error.value.code == "UPLOAD_FAILED"
    assert not env.zip_path.exists()


@pytest.mark.parametrize("is_staging", [False, True])
def test_push_integration_cli_characterization_staging_and_prod(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    restore_logging_and_config: None,
    no_telemetry: list[Any],
    *,
    is_staging: bool,
) -> None:
    env: _FakeBuildEnv = _FakeBuildEnv(monkeypatch, tmp_path)
    client: mock.MagicMock = _fake_client()
    config: SingleJson = {"auth_mode": "api_key"}
    monkeypatch.setattr(push_module, "load_dev_env_config", lambda: config)
    monkeypatch.setattr(push_module, "get_backend_api", lambda _config: client)

    args: list[str] = ["integration", INTEGRATION, *(["--staging"] if is_staging else [])]
    result = CliRunner().invoke(push_app, args)

    assert result.exit_code == 0, result.output
    assert env.build_calls == [(INTEGRATION, None, False)]
    assert client.mock_calls == [
        mock.call.get_integration_details(env.zip_path, is_staging=is_staging),
        mock.call.upload_integration(env.zip_path, IDENTIFIER, is_staging=is_staging),
    ]
    assert not env.zip_path.exists()
    assert len(no_telemetry) == 1

    failing: mock.MagicMock = _fake_client(upload_error=requests.HTTPError("503 unavailable"))
    monkeypatch.setattr(push_module, "get_backend_api", lambda _config: failing)
    result = CliRunner().invoke(push_app, [*args, "--keep-zip"])

    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    assert env.zip_path.exists()


def test_register_subcommands_is_idempotent_on_root_app(isolated_root_app: typer.Typer) -> None:
    mp.main._register_subcommands(isolated_root_app)  # ruff:ignore[private-member-access]
    mp.main._register_subcommands(isolated_root_app)  # ruff:ignore[private-member-access]

    keys: list[tuple[int, str | None]] = [
        (id(group.typer_instance), group.name if isinstance(group.name, str) else None)
        for group in isolated_root_app.registered_groups
    ]
    assert len(keys) == len(set(keys))
    assert len(keys) == len(mp.main._get_subcommands())  # ruff:ignore[private-member-access]

    result = CliRunner().invoke(isolated_root_app, ["push", "--help"])
    assert result.exit_code == 0, result.output
    assert "integration" in result.stdout


def test_deploy_integration_packaging_failures_and_snapshot_edge_cases(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    restore_logging_and_config: None,
) -> None:
    env: _FakeBuildEnv = _FakeBuildEnv(monkeypatch, tmp_path)

    def _exit(*_args: object, **_kwargs: object) -> Path:
        raise typer.Exit(1)

    monkeypatch.setattr(push_module.utils, "get_integration_identifier", _exit)
    with pytest.raises(IntegrationNotFoundError, match=r"definition\.yaml"):
        push_module.deploy_integration(INTEGRATION, client=_fake_client(), is_staging=True)
    assert env.build_calls == []

    monkeypatch.setattr(push_module.utils, "get_integration_identifier", lambda _path: IDENTIFIER)
    monkeypatch.setattr(push_module.utils, "find_built_integration_dir", _exit)
    with pytest.raises(BuildFailedError, match="Could not package"):
        push_module.deploy_integration(INTEGRATION, client=_fake_client(), is_staging=True)

    monkeypatch.setattr(push_module.utils, "find_built_integration_dir", lambda *_a, **_k: env.built_dir)
    custom_dst: Path = tmp_path / "custom_dst"
    custom_dst.mkdir()
    mp.core.config.set_custom_dst(custom_dst)

    def _unset() -> bool:
        raise ValueError

    monkeypatch.setattr(mp.core.config, "is_quiet", _unset)
    quiet_writes: list[bool] = []
    monkeypatch.setattr(mp.core.config, "set_is_quiet", lambda *, value: quiet_writes.append(value))
    push_module.deploy_integration(INTEGRATION, client=_fake_client(), is_staging=False)

    assert mp.core.config.get_custom_dst() == custom_dst.resolve()
    assert quiet_writes == [True]  # only the fake build wrote quiet; the unset value was not restored


def test_get_backend_api_or_raise_infers_auth_mode_and_returns_logged_in_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    built: list[str] = []
    client: mock.MagicMock = mock.MagicMock()

    def _build(mode: str, _config: object) -> mock.MagicMock:
        built.append(mode)
        return client

    monkeypatch.setattr(dev_env_utils, "_build_client", _build)
    assert dev_env_utils.get_backend_api_or_raise({"api_key": "k", "api_root": "https://soar.test"}) is client
    assert dev_env_utils.get_backend_api_or_raise({"auth_mode": "gcp"}) is client
    assert built == ["api_key", "gcp"]
    assert client.login.call_count == 2


def _definition_names(folder: Path) -> tuple[str, str]:
    data: dict[str, Any] = yaml.safe_load((folder / mp.core.constants.DEFINITION_FILE).read_text(encoding="utf-8"))
    return str(data["identifier"]), str(data.get("name") or "")


@pytest.fixture(scope="module")
def repo_definitions() -> dict[Path, tuple[str, str]]:
    """Read every repo integration identifier and display name once."""
    if not REPO_INTEGRATIONS_ROOT.is_dir():
        pytest.skip("content/response_integrations is not available in this checkout")
    return {
        definition.parent: _definition_names(definition.parent)
        for pattern in ("*/*/definition.yaml", "*/*/*/definition.yaml")
        for definition in sorted(REPO_INTEGRATIONS_ROOT.glob(pattern))
    }


@pytest.fixture
def repo_integrations(monkeypatch: pytest.MonkeyPatch, repo_definitions: dict[Path, tuple[str, str]]) -> list[Path]:
    monkeypatch.setattr(mp.core.file_utils, "create_or_get_integrations_dir", lambda: REPO_INTEGRATIONS_ROOT)
    monkeypatch.setattr(
        local_resolution.integration_utils, "get_integration_identifier", lambda path: repo_definitions[path][0]
    )
    monkeypatch.setattr(local_resolution, "_read_definition_names", repo_definitions.__getitem__)
    return list(repo_definitions)


def test_push_resolves_every_repo_integration_by_identifier_folder_and_display_name(
    repo_integrations: list[Path], repo_definitions: dict[Path, tuple[str, str]]
) -> None:
    assert len(repo_integrations) >= EXPECTED_MIN_REPO_INTEGRATIONS
    unresolved: list[str] = []
    for folder in repo_integrations:
        identifier, display_name = repo_definitions[folder]
        for query in dict.fromkeys((identifier, folder.name, display_name)):
            try:
                found: local_resolution.LocalIntegration = local_resolution.resolve_local_integration(
                    query, src=None, custom=False
                )
            except IntegrationNotFoundError as e:
                unresolved.append(f"{query}: {e.message}")
                continue
            if (found.path, found.identifier, found.built) != (folder, identifier, False):
                unresolved.append(f"{query}: resolved to {found.path.name}")

    assert unresolved == []


@pytest.mark.parametrize(
    ("query", "folder"),
    [
        ("HTTP", "http_integration"),
        ("Twilio", "twilio_integration"),
        ("AWSCloudTrail", "aws_cloud_trail"),
        ("VSphere", "v_sphere"),
        ("URLVoid", "url_void"),
        ("AzureADIdentityProtection", "azure_ad_identity_protection"),
        ("url void", "url_void"),
    ],
)
def test_push_resolution_handles_acronyms_and_integration_suffix(
    repo_integrations: list[Path], query: str, folder: str
) -> None:
    found: local_resolution.LocalIntegration = local_resolution.resolve_local_integration(query, src=None, custom=False)

    assert found.path.name == folder
    assert mp.core.file_utils.create_or_get_integrations_dir() in found.path.parents


def _set_identifier(folder: Path, identifier: str) -> None:
    definition: Path = folder / mp.core.constants.DEFINITION_FILE
    data: dict[str, Any] = yaml.safe_load(definition.read_text(encoding="utf-8"))
    data["identifier"] = identifier
    definition.write_text(yaml.safe_dump(data), encoding="utf-8")


def test_push_resolution_scans_src_and_custom_roots_and_reports_ambiguity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, non_built_integration: Path, caplog: pytest.LogCaptureFixture
) -> None:
    integrations_root: Path = tmp_path / "integrations"
    custom_root: Path = integrations_root / mp.core.constants.CUSTOM_REPO_NAME
    shutil.copytree(non_built_integration, custom_root / "acme_http_integration")
    _set_identifier(custom_root / "acme_http_integration", "AcmeHTTP")
    src: Path = tmp_path / "src"
    shutil.copytree(non_built_integration, src / "ab_cd")
    _set_identifier(src / "ab_cd", "AbCdOne")
    shutil.copytree(non_built_integration, src / "abc_d")
    _set_identifier(src / "abc_d", "AbcDTwo")
    monkeypatch.setattr(mp.core.file_utils, "create_or_get_integrations_dir", lambda: integrations_root)
    monkeypatch.setattr(
        local_resolution.integration_utils, "get_integration_identifier", lambda path: _definition_names(path)[0]
    )

    custom: local_resolution.LocalIntegration = local_resolution.resolve_local_integration(
        "AcmeHTTP", src=None, custom=True
    )
    assert (custom.path.name, custom.identifier) == ("acme_http_integration", "AcmeHTTP")
    assert "Could not find source integration" not in caplog.text
    assert local_resolution.resolve_local_integration("acme http", src=None, custom=True).path == custom.path
    with pytest.raises(IntegrationNotFoundError, match="not found in the local repository"):
        local_resolution.resolve_local_integration("AcmeHTTP", src=None, custom=False)

    assert local_resolution.resolve_local_integration("abcdone", src=src, custom=False).path == src / "ab_cd"
    with pytest.raises(IntegrationNotFoundError, match="more than one local integration: 'ab_cd', 'abc_d'"):
        local_resolution.resolve_local_integration("A.B.C.D", src=src, custom=False)


def test_deploy_integration_builds_the_resolved_folder_for_identifier_and_display_name_queries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, non_built_integration: Path, restore_logging_and_config: None
) -> None:
    env: _FakeBuildEnv = _FakeBuildEnv(monkeypatch, tmp_path)
    integrations_root: Path = tmp_path / "repo_integrations"
    http_folder: Path = integrations_root / "third_party" / "community" / "http_integration"
    shutil.copytree(non_built_integration, http_folder)
    _set_identifier(http_folder, "HTTP")
    monkeypatch.setattr(mp.core.file_utils, "create_or_get_integrations_dir", lambda: integrations_root)
    monkeypatch.setattr(push_module.utils, "get_integration_identifier", lambda path: _definition_names(path)[0])

    for query in ("HTTP", "http", "http_integration"):
        deployed: DeployedIntegration = push_module.deploy_integration(query, client=_fake_client(), is_staging=True)
        assert deployed.identifier == IDENTIFIER  # the fake backend echoes its own identifier

    assert [name for name, _src, _custom in env.build_calls] == ["http_integration"] * 3


def test_custom_flag_searches_only_the_custom_tier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, non_built_integration: Path
) -> None:
    integrations_root: Path = tmp_path / "integrations"
    shutil.copytree(non_built_integration, integrations_root / "google" / "virus_total")
    _set_identifier(integrations_root / "google" / "virus_total", "VirusTotal")
    shutil.copytree(non_built_integration, integrations_root / "custom" / "acme_tool")
    _set_identifier(integrations_root / "custom" / "acme_tool", "AcmeTool")
    monkeypatch.setattr(mp.core.file_utils, "create_or_get_integrations_dir", lambda: integrations_root)
    monkeypatch.setattr(
        local_resolution.integration_utils, "get_integration_identifier", lambda path: _definition_names(path)[0]
    )

    for query in ("virus_total", "VirusTotal"):
        assert local_resolution.resolve_local_integration(query, src=None, custom=False).path.parent.name == "google"
        with pytest.raises(IntegrationNotFoundError, match="not found in the custom repository"):
            local_resolution.resolve_local_integration(query, src=None, custom=True)
    for query in ("acme_tool", "AcmeTool"):
        assert local_resolution.resolve_local_integration(query, src=None, custom=True).path.parent.name == "custom"
        with pytest.raises(IntegrationNotFoundError, match="not found in the local repository"):
            local_resolution.resolve_local_integration(query, src=None, custom=False)


def test_unexpected_build_errors_become_build_failed_and_restore_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, restore_logging_and_config: None
) -> None:
    class _ParallelRunError(Exception):
        """Stands in for the error a failing parallel build raises."""

    env: _FakeBuildEnv = _FakeBuildEnv(monkeypatch, tmp_path)
    mp.core.config.set_is_verbose(value=True)
    env.build_error = _ParallelRunError("worker crashed")

    with pytest.raises(BuildFailedError, match=f"Build failed for integration '{INTEGRATION}'") as failed:
        push_module.deploy_integration(INTEGRATION, client=_fake_client(), is_staging=True)

    assert isinstance(failed.value.__cause__, _ParallelRunError)
    assert mp.core.config.is_verbose() is True


def test_expected_push_failures_log_one_line_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, restore_logging_and_config: None, no_telemetry: list[Any]
) -> None:
    _FakeBuildEnv(monkeypatch, tmp_path)
    monkeypatch.setattr(push_module, "load_dev_env_config", lambda: {"auth_mode": "api_key"})
    monkeypatch.setattr(push_module, "get_backend_api", lambda _config: _fake_client())

    result = CliRunner().invoke(push_app, ["integration", "nosuch_integration"])

    assert result.exit_code == 1
    assert "Traceback" not in result.output
