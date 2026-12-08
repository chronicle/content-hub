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

"""`mp push integration --built --src <path>`: already-built V1/V2/`.zip` packages through the root CLI."""

from __future__ import annotations

import base64
import dataclasses
import io
import json
import shutil
import sys
import tempfile
import zipfile
from typing import TYPE_CHECKING, Any
from unittest import mock

import pytest
from typer.testing import CliRunner

import mp.core.config
import mp.core.file_utils
from mp.dev_env import built_package, chronicle_api
from mp.dev_env.api import BackendAPI
from mp.dev_env.sub_commands.integration import push as push_module
from mp.dev_env.sub_commands.integration import utils as integration_utils
from mp.telemetry import constants as telemetry_constants
from test_mp.test_dev_env.http_fakes import FakeResponse, FakeSession

from .built_packages import (
    IDENTIFIER,
    V1_SCRIPT,
    V2_SCRIPT,
    make_v1_package,
    make_v2_package,
    mark_encrypted,
    snapshot,
    zip_folder,
)

if TYPE_CHECKING:
    from pathlib import Path

    import typer
    from typer.testing import Result

    from mp.core.custom_types import SingleJson
    from mp.dev_env.models import DeployedIntegration

DEF_FILE: str = f"Integration-{IDENTIFIER}.def"
ACTIONDEF_FILE: str = "ActionsDefinitions/Custom_Enrich.actiondef"
SCRIPT_FILE: str = "ActionsScripts/Custom_Enrich.py"


@dataclasses.dataclass
class _UploadRecorder:
    """A dev-env client that records `mp push` package inspection and uploads."""

    calls: list[tuple[str, Any]] = dataclasses.field(default_factory=list)
    uploads: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    remote_identifier: str | None = None

    def get_integration_details(self, zip_path: Path, *, is_staging: bool = False) -> SingleJson:
        self.calls.append(("get_integration_details", is_staging))
        return {"identifier": self.remote_identifier}

    def upload_integration(self, zip_path: Path, integration_id: str, *, is_staging: bool = False) -> SingleJson:
        with zipfile.ZipFile(zip_path) as archive:
            files: dict[str, bytes] = {name: archive.read(name) for name in archive.namelist()}
        self.uploads.append({"zip": zip_path, "id": integration_id, "staging": is_staging, "files": files})
        self.calls.append(("upload_integration", integration_id))
        return {}


@dataclasses.dataclass
class _PushHarness:
    app: typer.Typer
    client: _UploadRecorder
    repo: Path
    content: Path
    out: Path
    temp_root: Path
    logins: list[int]
    builds: list[tuple[str, Path | None, bool]]
    monkeypatch: pytest.MonkeyPatch

    def invoke(self, *args: str) -> Result:
        self.monkeypatch.setattr(sys, "argv", ["mp", *args])
        return CliRunner().invoke(self.app, list(args))

    def files(self) -> dict[str, bytes]:
        uploaded: dict[str, bytes] = self.client.uploads[-1]["files"]
        return uploaded


@pytest.fixture
def push_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated_root_app: typer.Typer) -> _PushHarness:
    repo: Path = tmp_path / "repo"
    content: Path = repo / "content" / "response_integrations"
    out: Path = repo / "out" / "content" / "response_integrations"
    temp_root: Path = tmp_path / "system_tmp"
    for folder in (content, out, temp_root):
        folder.mkdir(parents=True)
    harness: _PushHarness = _PushHarness(
        app=isolated_root_app,
        client=_UploadRecorder(),
        repo=repo,
        content=content,
        out=out,
        temp_root=temp_root,
        logins=[],
        builds=[],
        monkeypatch=monkeypatch,
    )

    def _login() -> dict[str, str]:
        harness.logins.append(1)
        return {"auth_mode": "api_key"}

    def _build(integration: str, src: Path | None = None, *, custom: bool = False) -> None:
        harness.builds.append((integration, src, custom))
        built: Path = out / "custom" / IDENTIFIER
        built.mkdir(parents=True, exist_ok=True)

    def _zip(integration_dir: Path, *, custom: bool = False) -> Path:
        zip_path: Path = integration_dir.with_suffix(".zip")
        with zipfile.ZipFile(zip_path, "w") as archive:
            archive.writestr("from_source.txt", "built from source")
        return zip_path

    monkeypatch.setattr(mp.core.config, "get_marketplace_path", lambda: repo)
    monkeypatch.setattr(mp.core.file_utils, "create_or_get_integrations_dir", lambda: content)
    monkeypatch.setattr(mp.core.file_utils, "create_or_get_out_integrations_dir", lambda: out)
    monkeypatch.setattr(tempfile, "tempdir", str(temp_root))
    monkeypatch.setattr(push_module, "load_dev_env_config", _login)
    monkeypatch.setattr(push_module, "get_backend_api", lambda _config: harness.client)
    monkeypatch.setattr(integration_utils, "build_integration", _build)
    monkeypatch.setattr(integration_utils, "find_built_integration_dir", lambda *_a, **_k: out / "custom" / IDENTIFIER)
    monkeypatch.setattr(integration_utils, "zip_integration_dir", _zip)
    monkeypatch.setattr(push_module, "minor_version_bump", lambda *_a, **_k: None)
    return harness


def test_built_v1_folder_pushes_to_staging_and_production_without_building_or_touching_user_files(
    push_cli: _PushHarness, tmp_path: Path, no_telemetry: list[Any]
) -> None:
    v1: Path = make_v1_package(tmp_path / "user")
    before: dict[str, bytes] = snapshot(v1)

    staging: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", str(v1), "--staging")
    assert staging.exit_code == 0, staging.output
    upload: dict[str, Any] = push_cli.client.uploads[-1]
    assert (upload["id"], upload["staging"]) == (IDENTIFIER, True)
    assert json.loads(upload["files"][DEF_FILE])["IsCustom"] is False
    assert upload["files"][SCRIPT_FILE] == V1_SCRIPT.encode()
    assert not upload["zip"].exists()

    production: Result = push_cli.invoke("push", "integration", "Mock Custom Integration", "--built", "--src", str(v1))
    assert production.exit_code == 0, production.output
    assert (push_cli.client.uploads[-1]["staging"], len(push_cli.client.uploads)) == (False, 2)
    assert push_cli.builds == []
    assert snapshot(v1) == before
    assert list(push_cli.temp_root.iterdir()) == []

    assert "built" in telemetry_constants.ALLOWED_COMMAND_ARGUMENTS
    assert [payload.command for payload in no_telemetry] == ["dev-env push integration"] * 2


@pytest.mark.parametrize(
    "layout",
    ["v2_folder", "v2_zip_wrapped", "v1_zip_root", "parent_with_v2_zip", "parent_with_v1_zip_wrapped"],
)
def test_v2_exports_and_zip_packages_normalize_to_v1_before_upload(
    push_cli: _PushHarness, tmp_path: Path, layout: str
) -> None:
    exports: Path = tmp_path / "exports"
    source: Path
    if layout == "v2_folder":
        source = make_v2_package(exports)
    elif layout == "v2_zip_wrapped":
        source = zip_folder(make_v2_package(tmp_path / "raw"), exports / "export.zip", wrap="Export", macos_junk=True)
    elif layout == "v1_zip_root":
        source = zip_folder(make_v1_package(tmp_path / "raw"), exports / "export.zip")
    else:
        maker = make_v2_package if "v2" in layout else make_v1_package
        source = exports
        zip_folder(maker(tmp_path / "raw"), exports / "MockIntegration.zip", wrap=None if "v2" in layout else "pkg")
    before: dict[str, bytes] = snapshot(source)

    result: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", str(source), "--staging")
    assert result.exit_code == 0, result.output
    files: dict[str, bytes] = push_cli.files()
    assert {DEF_FILE, ACTIONDEF_FILE, SCRIPT_FILE} <= set(files)
    assert "metadata.json" not in files
    assert f"{IDENTIFIER}.json" not in files
    assert files[SCRIPT_FILE] == (V2_SCRIPT if "v2" in layout else V1_SCRIPT).encode()
    assert push_cli.builds == []
    assert snapshot(source) == before
    assert list(push_cli.temp_root.iterdir()) == []


def test_flag_combinations_exit_2_before_logging_in(push_cli: _PushHarness, tmp_path: Path) -> None:
    v1: Path = make_v1_package(tmp_path / "user")
    for args, message in (
        (("--built",), "--built requires --src <path>."),
        (("--built", "--custom"), "--built requires --src <path>."),
        (("--built", "--src", str(v1), "--custom"), "--built cannot be combined with --custom."),
        (("--src", str(v1), "--custom"), "--src cannot be combined with --custom."),
    ):
        result: Result = push_cli.invoke("push", "integration", IDENTIFIER, *args, "--staging")
        assert result.exit_code == 2, result.output
        assert message in " ".join(result.output.split())
    assert (push_cli.logins, push_cli.client.calls, push_cli.builds) == ([], [], [])


def test_src_auto_detects_built_packages_and_prefers_non_built_source_unless_built(
    push_cli: _PushHarness, tmp_path: Path, non_built_integration: Path
) -> None:
    mixed: Path = tmp_path / "mixed"
    shutil.copytree(non_built_integration, mixed / "customer_folder")
    make_v1_package(mixed, "built_copy")

    # --built picks the built package even when non-built source sits in the same --src folder.
    built: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", str(mixed), "--staging")
    assert built.exit_code == 0, built.output
    assert (push_cli.builds, len(push_cli.client.uploads)) == ([], 1)

    # Without --built, the non-built source in --src wins and is built by its folder name.
    source: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--src", str(mixed), "--staging")
    assert source.exit_code == 0, source.output
    assert push_cli.builds == [("customer_folder", mixed, False)]
    assert "from_source.txt" in push_cli.files()

    # With only a built package in --src, it is detected without --built.
    shutil.rmtree(mixed / "customer_folder")
    detected: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--src", str(mixed), "--staging")
    assert detected.exit_code == 0, detected.output
    assert len(push_cli.builds) == 1
    assert push_cli.files()[SCRIPT_FILE] == V1_SCRIPT.encode()

    # --built with a --src that only holds non-built source fails cleanly without building.
    only_source: Path = tmp_path / "only_source"
    shutil.copytree(non_built_integration, only_source / IDENTIFIER)
    missing: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", str(only_source))
    assert missing.exit_code == 1, missing.output
    assert "omit --built" in " ".join(missing.output.split())
    assert len(push_cli.builds) == 1


def test_src_never_falls_back_to_a_repository_namesake(
    push_cli: _PushHarness, tmp_path: Path, non_built_integration: Path
) -> None:
    shutil.copytree(non_built_integration, push_cli.content / "third_party" / "community" / IDENTIFIER)
    exports: Path = tmp_path / "exports"
    zip_folder(make_v1_package(tmp_path / "raw"), exports / "CustomerExport.zip")

    result: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--src", str(exports), "--staging")
    assert result.exit_code == 0, result.output
    assert push_cli.builds == []
    assert push_cli.files()[SCRIPT_FILE] == V1_SCRIPT.encode()
    assert "pyproject.toml" not in push_cli.files()

    empty: Path = tmp_path / "empty"
    empty.mkdir()
    not_found: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--src", str(empty))
    assert not_found.exit_code == 1
    assert push_cli.builds == []
    assert len(push_cli.client.uploads) == 1


def test_built_package_preserves_its_own_is_custom_field(push_cli: _PushHarness, tmp_path: Path) -> None:
    custom: Path = make_v1_package(tmp_path / "exports", "CustomerCopy")
    def_path: Path = custom / DEF_FILE
    def_path.write_text(
        json.dumps({**json.loads(def_path.read_text(encoding="utf-8")), "IsCustom": True}), encoding="utf-8"
    )
    before: dict[str, bytes] = snapshot(custom)

    result: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", str(custom))
    assert result.exit_code == 0, result.output
    assert json.loads(push_cli.files()[DEF_FILE])["IsCustom"] is True
    assert snapshot(custom) == before


def test_keep_zip_writes_the_staged_package_under_out_or_cwd_and_never_into_src(
    push_cli: _PushHarness, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exports: Path = tmp_path / "exports"
    archive: Path = zip_folder(make_v2_package(tmp_path / "raw"), exports / f"{IDENTIFIER}.zip")
    before: dict[str, bytes] = snapshot(archive)
    archive_mtime: int = archive.stat().st_mtime_ns

    in_repo: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", str(archive), "--keep-zip")
    assert in_repo.exit_code == 0, in_repo.output
    kept: Path = push_cli.out / "custom" / f"{IDENTIFIER}.zip"
    with zipfile.ZipFile(kept) as handle:
        assert {DEF_FILE, ACTIONDEF_FILE, SCRIPT_FILE} <= set(handle.namelist())
        assert "metadata.json" not in handle.namelist()
    assert "Kept the uploaded package" in in_repo.output

    # Outside a configured repository the copy lands in the current folder.
    def _unconfigured() -> Path:
        raise ValueError

    monkeypatch.setattr(mp.core.config, "get_marketplace_path", _unconfigured)
    elsewhere: Path = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    outside: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", str(archive), "--keep-zip")
    assert outside.exit_code == 0, outside.output
    assert (elsewhere / f"{IDENTIFIER}.zip").is_file()

    # A repeated push never overwrites the earlier copy.
    again: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", str(archive), "--keep-zip")
    assert again.exit_code == 0, again.output
    assert (elsewhere / f"{IDENTIFIER}.upload.zip").is_file()

    # Running from the --src folder never overwrites the user's archive or writes into a --src folder.
    monkeypatch.chdir(exports)
    same_name: Result = push_cli.invoke(
        "push", "integration", IDENTIFIER, "--built", "--src", str(archive), "--keep-zip"
    )
    assert same_name.exit_code == 0, same_name.output
    assert (exports / f"{IDENTIFIER}.upload.zip").is_file()
    (exports / f"{IDENTIFIER}.upload.zip").unlink()
    folder: Path = make_v1_package(exports, "folder_pkg")
    folder_before: dict[str, bytes] = snapshot(folder)
    monkeypatch.chdir(folder)
    inside: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", str(folder), "--keep-zip")
    assert inside.exit_code == 0, inside.output
    assert "Not keeping the upload zip" in " ".join(inside.output.split())
    assert snapshot(folder) == folder_before

    assert {k: v for k, v in snapshot(archive).items() if not k.startswith("folder_pkg")} == before
    assert archive.stat().st_mtime_ns == archive_mtime
    assert push_cli.builds == []
    assert list(push_cli.temp_root.iterdir()) == []


def test_keep_zip_never_overwrites_an_existing_export_in_cwd_and_waits_for_a_successful_upload(
    push_cli: _PushHarness, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _unconfigured() -> Path:
        raise ValueError

    monkeypatch.setattr(mp.core.config, "get_marketplace_path", _unconfigured)
    workdir: Path = tmp_path / "work"
    folder: Path = make_v1_package(workdir, "MyInt")
    export: Path = zip_folder(folder, workdir / f"{IDENTIFIER}.zip")
    export_bytes: bytes = export.read_bytes()
    monkeypatch.chdir(workdir)

    first: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", "MyInt", "--keep-zip")
    second: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", "MyInt", "--keep-zip")

    assert (first.exit_code, second.exit_code) == (0, 0), (first.output, second.output)
    assert export.read_bytes() == export_bytes
    for kept in (workdir / f"{IDENTIFIER}.upload.zip", workdir / f"{IDENTIFIER}.upload.2.zip"):
        with zipfile.ZipFile(kept) as handle:
            assert DEF_FILE in handle.namelist()
    assert f"{IDENTIFIER}.upload.2.zip" in "".join(second.output.split())

    def _rejected(*_args: object, **_kwargs: object) -> SingleJson:
        msg: str = "503 Service Unavailable"
        raise RuntimeError(msg)

    monkeypatch.setattr(push_cli.client, "upload_integration", _rejected)
    failed: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", "MyInt", "--keep-zip")
    assert failed.exit_code == 1
    assert "Kept the uploaded package" not in failed.output
    assert not (workdir / f"{IDENTIFIER}.upload.3.zip").exists()
    assert export.read_bytes() == export_bytes
    assert list(push_cli.temp_root.iterdir()) == []


def _latin1_script_package(parent: Path) -> Path:
    package: Path = make_v1_package(parent, "latin")
    (package / "ActionsScripts" / "Custom_Enrich.py").write_bytes(b"# caf\xe9\n")
    return package


@pytest.mark.parametrize(
    ("layout", "fragment"),
    [
        ("encrypted", "encrypted"),
        ("empty", "empty.zip is not an already-built"),
        ("latin1_script", "is not valid UTF-8"),
        ("zip_slip", "unsafe archive entry"),
    ],
)
def test_broken_built_packages_fail_before_uploading(
    push_cli: _PushHarness, tmp_path: Path, layout: str, fragment: str
) -> None:
    package: Path
    if layout == "encrypted":
        package = mark_encrypted(zip_folder(make_v1_package(tmp_path / "raw"), tmp_path / "locked.zip"))
    elif layout == "empty":
        package = tmp_path / "empty.zip"
        zipfile.ZipFile(package, "w").close()
    elif layout == "zip_slip":
        package = tmp_path / "evil.zip"
        with zipfile.ZipFile(package, "w") as archive:
            archive.writestr(DEF_FILE, json.dumps({"Identifier": IDENTIFIER}))
            archive.writestr("../evil.py", "boom")
    else:
        package = _latin1_script_package(tmp_path / "user")
    before: dict[str, bytes] = snapshot(package)

    result: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--built", "--src", str(package), "--staging")
    assert result.exit_code == 1, result.output
    assert fragment in " ".join(result.output.split())
    assert "mp_built_" not in result.output
    assert push_cli.client.uploads == []
    assert not (tmp_path / "evil.py").exists()
    assert snapshot(package) == before
    assert list(push_cli.temp_root.iterdir()) == []


class _CapturingSession(FakeSession):
    """A `FakeSession` that also keeps the multipart files the Chronicle client uploads."""

    def __init__(self) -> None:
        super().__init__()
        self.files: list[bytes] = []

    def post(
        self,
        url: str,
        json: object = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        **kwargs: object,
    ) -> FakeResponse:
        files: Any = kwargs.get("files")
        if files is not None:
            self.files.append(files["file"][1])
        return super().post(url, json=json, params=params, timeout=timeout)


def _zip_names(data: bytes) -> set[str]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return set(archive.namelist())


def test_normalized_v2_package_uploads_as_v1_zip_to_chronicle_and_legacy_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    instance: str = "projects/my-proj/locations/us/instances/iid-123"
    upload_base: str = f"https://us-chronicle.googleapis.com/upload/v1alpha/{instance}"
    gcp_session: _CapturingSession = _CapturingSession()
    gcp_session.add("POST", f"{upload_base}/integrations:extractIntegrationDetails", FakeResponse({
        "integrationIdentifier": IDENTIFIER
    }))  # fmt: skip
    gcp_session.add("POST", f"{upload_base}/integrations:import", FakeResponse({}))
    monkeypatch.setattr("google.auth.default", lambda scopes=None: (mock.MagicMock(), "proj"))
    monkeypatch.setattr(chronicle_api, "AuthorizedSession", lambda _credentials: gcp_session)
    gcp: chronicle_api.ChronicleClient = chronicle_api.ChronicleClient(
        project="my-proj", location="US", instance="iid-123"
    )

    legacy_session: FakeSession = FakeSession()
    root: str = "https://soar.test/api/external/v1/ide"
    legacy_session.add("POST", f"{root}/GetPackageDetails?format=camel&isStaging=true", FakeResponse({}))
    legacy_session.add("POST", f"{root}/ImportPackage?format=camel&isStaging=true", FakeResponse({}))
    legacy: BackendAPI = BackendAPI(api_root="https://soar.test", api_key="test_key")
    legacy.session = legacy_session  # ty: ignore[invalid-assignment]

    with built_package.stage_built_package(make_v2_package(tmp_path)) as staged:
        for client in (gcp, legacy):
            deployed: DeployedIntegration = built_package.deploy_built_integration(
                staged, client=client, is_staging=True
            )
            assert (deployed.identifier, deployed.built_dir) == (IDENTIFIER, staged)

    legacy_zips: list[bytes] = [base64.b64decode(call.json["data"]) for call in legacy_session.calls]
    assert len(gcp_session.files) == len(legacy_zips) == 2
    for data in (*gcp_session.files, *legacy_zips):
        names: set[str] = _zip_names(data)
        assert {DEF_FILE, ACTIONDEF_FILE, SCRIPT_FILE} <= names
        assert "metadata.json" not in names
    assert legacy_session.calls[1].json["integrationIdentifier"] == IDENTIFIER


def test_keep_zip_never_writes_into_src_parent_dir_and_warns_on_write_error(
    push_cli: _PushHarness, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Outside a repo, `--src .` holding `export.zip` must not write `<Identifier>.zip` into `--src`.
    empty_repo: Path = tmp_path / "no_repo"
    empty_repo.mkdir()
    monkeypatch.setattr("mp.core.config.get_marketplace_path", lambda: empty_repo)

    parent: Path = tmp_path / "exports"
    parent.mkdir()
    zip_folder(make_v1_package(tmp_path / "raw"), parent / "export.zip")
    before: dict[str, bytes] = snapshot(parent)
    monkeypatch.chdir(parent)

    args: tuple[str, ...] = ("push", "integration", IDENTIFIER, "--staging", "--built", "--src", ".", "--keep-zip")
    first: Result = push_cli.invoke(*args)
    assert first.exit_code == 0, first.output
    assert snapshot(parent) == before
    assert "inside --src" in " ".join(first.output.split())

    # Repeating the exact same push must still succeed (no ambiguous second zip written into --src).
    second: Result = push_cli.invoke(*args)
    assert second.exit_code == 0, second.output
    assert len(push_cli.client.uploads) == 2

    # When keeping the zip fails AFTER upload succeeded, warn instead of failing the push.
    other_cwd: Path = tmp_path / "elsewhere"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)

    def _boom(_zip_path: Path, _dest: Path) -> Path:
        err: str = "read-only filesystem"
        raise PermissionError(err)

    monkeypatch.setattr(built_package, "_keep_zip", _boom)
    third: Result = push_cli.invoke(
        "push", "integration", IDENTIFIER, "--staging", "--built", "--src", str(parent / "export.zip"), "--keep-zip"
    )
    assert third.exit_code == 0, third.output
    assert "could not keep the upload zip" in " ".join(third.output.split())
    assert len(push_cli.client.uploads) == 3


def test_deploy_built_uses_remote_identifier_from_details(push_cli: _PushHarness, tmp_path: Path) -> None:
    push_cli.client.remote_identifier = "RemoteIdentifier"
    v1_dir: Path = make_v1_package(tmp_path / "pkg")
    result: Result = push_cli.invoke("push", "integration", IDENTIFIER, "--staging", "--built", "--src", str(v1_dir))
    assert result.exit_code == 0, result.output
    assert push_cli.client.uploads[-1]["id"] == "RemoteIdentifier"
