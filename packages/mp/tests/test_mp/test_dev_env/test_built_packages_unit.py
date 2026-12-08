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

"""Unit tests for already-built package staging, V2 normalization, `.zip` safety, and `mp push` resolution."""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path
from typing import Any

import pytest

import mp.core.file_utils
from mp.core.data_models.integrations.action.metadata import ActionMetadata
from mp.dev_env import built_package, local_resolution
from mp.dev_env.errors import BuildFailedError, IntegrationNotFoundError

from .built_packages import (
    ACTION_NAME,
    DISPLAY_NAME,
    IDENTIFIER,
    LONG_PARAM,
    V1_SCRIPT,
    V2_SCRIPT,
    make_v1_package,
    make_v2_package,
    read_zip_json,
    snapshot,
    write_json,
    zip_folder,
    zip_with_entry,
)

DEF_FILE: str = f"Integration-{IDENTIFIER}.def"
ACTIONDEF: str = "ActionsDefinitions/Custom_Enrich.actiondef"


@pytest.fixture
def repo_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """Point the content and out integration roots at empty temporary folders."""
    content: Path = tmp_path / "repo" / "content" / "response_integrations"
    out: Path = tmp_path / "repo" / "out" / "content" / "response_integrations"
    content.mkdir(parents=True)
    out.mkdir(parents=True)
    monkeypatch.setattr(mp.core.file_utils, "create_or_get_integrations_dir", lambda: content)
    monkeypatch.setattr(mp.core.file_utils, "create_or_get_out_integrations_dir", lambda: out)
    return content, out


def _actiondef(staged: Path, stem: str = "Custom_Enrich") -> dict[str, Any]:
    data: dict[str, Any] = json.loads((staged / "ActionsDefinitions" / f"{stem}.actiondef").read_text("utf-8"))
    return data


def _copy_non_built(non_built_integration: Path, parent: Path) -> Path:
    parent.mkdir(parents=True, exist_ok=True)
    return Path(shutil.copytree(non_built_integration, parent / IDENTIFIER))


def test_v1_folder_detection_lenient_actions_and_staging_never_mutate_the_user_folder(tmp_path: Path) -> None:
    v1: Path = make_v1_package(tmp_path / "user")
    before: dict[str, bytes] = snapshot(v1)

    assert built_package.built_dir_format(v1) == built_package.PACKAGE_V1
    assert built_package.is_built_package(v1)
    assert built_package.inspect_built_package(v1) == built_package.BuiltPackageInfo(IDENTIFIER, DISPLAY_NAME)

    # Content Hub certification rejects this customer action outright.
    with pytest.raises(ValueError, match="Failed to load json"):
        ActionMetadata.from_built_path(v1)

    with built_package.stage_built_package(v1) as staged:
        assert staged != v1
        # The lenient customer action definition is staged byte-for-byte, never re-validated.
        assert (staged / ACTIONDEF).read_bytes() == (v1 / ACTIONDEF).read_bytes()
        assert _actiondef(staged)["Name"] == ACTION_NAME
        assert [p["Name"] for p in _actiondef(staged)["Parameters"]] == [LONG_PARAM, "Mode", "Verbose", "Level"]
        assert (staged / "ActionsScripts" / "Custom_Enrich.py").read_text(encoding="utf-8") == V1_SCRIPT

        work: Path = tmp_path / "work"
        work.mkdir()
        zip_path: Path = built_package.prepare_upload_zip(staged, work, custom=True)
        assert zip_path.parent == work
        with zipfile.ZipFile(zip_path) as archive:
            assert DEF_FILE in archive.namelist()
            assert read_zip_json(archive, DEF_FILE)["IsCustom"] is True
            assert read_zip_json(archive, "ActionsDefinitions/Custom_Enrich.actiondef")["IsCustom"] is True
            assert read_zip_json(archive, "Connectors/Feed.connectordef")["IsCustom"] is True
            assert archive.read("Managers/CustomManager.py") == b"# manager\n"
        assert json.loads((staged / DEF_FILE).read_text())["IsCustom"] is False

    assert not staged.exists()
    assert snapshot(v1) == before


def test_v2_export_normalizes_to_v1_with_display_names_async_and_string_param_types(tmp_path: Path) -> None:
    v2: Path = make_v2_package(tmp_path / "user")
    before: dict[str, bytes] = snapshot(v2)
    assert built_package.built_dir_format(v2) == built_package.PACKAGE_V2
    assert built_package.inspect_built_package(v2) == built_package.BuiltPackageInfo(IDENTIFIER, DISPLAY_NAME)

    with built_package.stage_built_package(v2) as staged:
        names: set[str] = {p.relative_to(staged).as_posix() for p in staged.rglob("*") if p.is_file()}
        assert names == {
            DEF_FILE,
            "ActionsDefinitions/Custom_Enrich.actiondef",
            "ActionsDefinitions/Unnamed.actiondef",
            "ActionsScripts/Custom_Enrich.py",
            "ActionsScripts/Unnamed.py",
            "Connectors/Feed.connectordef",
            "ConnectorsScripts/Feed.py",
            "Jobs/Sync.jobdef",
            "JobsScrips/Sync.py",
            "Managers/CustomManager.py",
        }
        definition: dict[str, Any] = json.loads((staged / DEF_FILE).read_text())
        assert (definition["Identifier"], definition["DisplayName"], definition["Version"]) == (
            IDENTIFIER,
            DISPLAY_NAME,
            3.0,
        )
        assert (definition["PythonVersion"], definition["IsCustom"]) == (3, True)
        assert "Parameters" not in definition
        assert definition["IntegrationProperties"] == [
            {
                "IntegrationIdentifier": IDENTIFIER,
                "PropertyName": "API Key",
                "PropertyDisplayName": "API Key",
                "PropertyDescription": "",
                "IsMandatory": True,
                "Value": "k",
                "PropertyType": 3,
            },
            {
                "IntegrationIdentifier": IDENTIFIER,
                "PropertyName": "Verify SSL",
                "PropertyDisplayName": "Verify SSL",
                "PropertyDescription": "",
                "IsMandatory": False,
                "Value": True,
                "PropertyType": 0,
            },
        ]

        action: dict[str, Any] = json.loads((staged / "ActionsDefinitions" / "Custom_Enrich.actiondef").read_text())
        assert (action["Name"], action["IsAsync"], action["Creator"], action["IsCustom"]) == (
            ACTION_NAME,
            True,
            "Customer",
            True,
        )
        assert (action["IntegrationIdentifier"], action["ScriptResultName"]) == (IDENTIFIER, "is_success")
        assert [(p["Name"], p["Type"], p["IsMandatory"], p["Value"]) for p in action["Parameters"]] == [
            ("Mode", 15, True, "fast"),
            ("Fields", 21, False, "a"),
            ("Playbook", 2, False, None),
        ]
        unnamed: dict[str, Any] = json.loads((staged / "ActionsDefinitions" / "Unnamed.actiondef").read_text())
        assert unnamed["Name"] == "Unnamed"
        connector: dict[str, Any] = json.loads((staged / "Connectors" / "Feed.connectordef").read_text())
        assert (connector["Name"], connector["Integration"], connector["Parameters"][0]["Type"]) == (
            "Feed",
            IDENTIFIER,
            1,
        )

        assert (staged / "ActionsScripts" / "Custom_Enrich.py").read_text(encoding="utf-8") == V2_SCRIPT
    assert snapshot(v2) == before

    # Without metadata.json: detected by Actions/ plus a top-level integration .json (camelCase keys).
    bare: Path = tmp_path / "bare"
    write_json(bare / "Integration-Bare.json", {"identifier": "Bare", "displayName": "Bare Int"})
    write_json(bare / "Actions" / "Go.json", {"displayName": "Go", "async": "true"})
    (bare / "Actions" / "Go.py").write_text("# go\n", encoding="utf-8")
    write_json(bare / "RN.json", [])
    assert built_package.inspect_built_package(bare) == built_package.BuiltPackageInfo("Bare", "Bare Int")
    with built_package.stage_built_package(bare) as staged_bare:
        assert (staged_bare / "Integration-Bare.def").is_file()
        assert (staged_bare / "RN.json").is_file()
        assert _actiondef(staged_bare, "Go")["IsAsync"] is True


@pytest.mark.parametrize("wrap", [None, "Exported Package"])
@pytest.mark.parametrize("make", [make_v1_package, make_v2_package])
def test_zip_packages_at_root_or_in_one_folder_stage_and_clean_up(
    tmp_path: Path,
    wrap: str | None,
    make: Any,  # ruff:ignore[any-type]
) -> None:
    folder: Path = make(tmp_path / "src")
    archive: Path = zip_folder(folder, tmp_path / "pkg.zip", wrap=wrap, macos_junk=True)
    before: dict[str, bytes] = snapshot(archive)

    assert built_package.is_built_package(archive)
    assert built_package.inspect_built_package(archive).identifier == IDENTIFIER
    with built_package.stage_built_package(archive) as staged:
        assert (staged / DEF_FILE).is_file()
        assert not (staged / "__MACOSX").exists()
        assert _actiondef(staged)["Name"] == ACTION_NAME
    assert not staged.exists()
    assert snapshot(archive) == before


@pytest.mark.parametrize(
    ("entry", "symlink"),
    [
        ("../evil.py", False),
        ("/abs/evil.py", False),
        (r"C:\evil.py", False),
        ("ActionsScripts/../../evil.py", False),
        ("link.py", True),
    ],
)
def test_zip_slip_absolute_and_symlink_entries_are_rejected_before_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry: str, *, symlink: bool
) -> None:
    archive: Path = zip_with_entry(tmp_path / "evil.zip", entry, symlink=symlink)
    stage_tmp: Path = tmp_path / "stage_tmp"
    stage_tmp.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(stage_tmp))
    with pytest.raises(BuildFailedError, match="unsafe archive entry"), built_package.stage_built_package(archive):
        pass
    with pytest.raises(BuildFailedError, match="unsafe archive entry"):
        built_package.inspect_built_package(archive)
    assert list(stage_tmp.iterdir()) == []

    broken: Path = tmp_path / "broken.zip"
    broken.write_bytes(b"not a zip")
    with pytest.raises(BuildFailedError, match=r"not a valid \.zip"):
        built_package.inspect_built_package(broken)


def test_push_resolution_auto_detects_built_src_and_requires_src_for_built(
    tmp_path: Path, repo_roots: tuple[Path, Path], non_built_integration: Path
) -> None:
    content, out = repo_roots
    v1: Path = make_v1_package(tmp_path / "user")

    # --src is the built folder itself; the name must match identifier, display name, or folder name.
    for name in (IDENTIFIER, "MockIntegration", DISPLAY_NAME, "MockCustom_v2"):
        local: local_resolution.LocalIntegration = local_resolution.resolve_local_integration(
            name, src=v1, custom=False
        )
        assert local == local_resolution.LocalIntegration(path=v1, identifier=IDENTIFIER, built=True)
        assert local_resolution.resolve_local_integration(name, src=v1, custom=False, built=True) == local
    with pytest.raises(IntegrationNotFoundError, match=f"contains integration '{IDENTIFIER}'"):
        local_resolution.resolve_local_integration("VirusTotal", src=v1, custom=False)

    # --src parent folder: built subfolders and .zip files; non-built source wins unless built=True.
    parent: Path = tmp_path / "parent"
    make_v2_package(parent, "export_v2")
    zip_folder(v1, parent / "other.zip")
    with pytest.raises(IntegrationNotFoundError, match="more than one already-built package"):
        local_resolution.resolve_local_integration(IDENTIFIER, src=parent, custom=False)
    assert local_resolution.resolve_local_integration("other", src=parent, custom=False).path == parent / "other.zip"
    source: Path = _copy_non_built(non_built_integration, parent)
    assert local_resolution.resolve_local_integration(
        IDENTIFIER, src=parent, custom=False
    ) == local_resolution.LocalIntegration(path=source, identifier=IDENTIFIER)
    assert local_resolution.resolve_local_integration(
        "other", src=parent, custom=False, built=True
    ) == local_resolution.LocalIntegration(path=parent / "other.zip", identifier=IDENTIFIER, built=True)

    # Repository without --src: only non-built source folders resolve; built=True without --src raises ValueError.
    make_v1_package(out / "third_party", IDENTIFIER)
    (content / "custom").mkdir()
    zip_folder(v1, content / "custom" / "customer.zip")
    with pytest.raises(IntegrationNotFoundError, match="was not found"):
        local_resolution.resolve_local_integration(IDENTIFIER, src=None, custom=False)
    with pytest.raises(IntegrationNotFoundError, match="was not found"):
        local_resolution.resolve_local_integration(IDENTIFIER, src=None, custom=True)
    with pytest.raises(ValueError, match="--built requires --src"):
        local_resolution.resolve_local_integration(IDENTIFIER, src=None, custom=False, built=True)

    # --built with a --src parent that only holds non-built source fails cleanly.
    only_source_parent: Path = tmp_path / "only_source"
    _copy_non_built(non_built_integration, only_source_parent)
    with pytest.raises(IntegrationNotFoundError, match="No already-built package"):
        local_resolution.resolve_local_integration(IDENTIFIER, src=only_source_parent, custom=False, built=True)


def test_windows_backslash_zip_extracts_nested_scripts_and_caps_zip_bombs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # PowerShell Compress-Archive uses backslash separators inside zip entries.
    win_zip: Path = tmp_path / "win_pkg.zip"
    with zipfile.ZipFile(win_zip, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(DEF_FILE, json.dumps({"Identifier": IDENTIFIER, "DisplayName": DISPLAY_NAME}))
        archive.writestr(r"ActionsDefinitions\Custom_Enrich.actiondef", json.dumps({"Name": ACTION_NAME}))
        archive.writestr(r"ActionsScripts\Custom_Enrich.py", "print('ok')\n")

    assert built_package.inspect_built_package(win_zip).identifier == IDENTIFIER
    with built_package.stage_built_package(win_zip) as staged:
        assert (staged / "ActionsScripts" / "Custom_Enrich.py").is_file()
        assert (staged / "ActionsDefinitions" / "Custom_Enrich.actiondef").is_file()

    # Uncompressed size cap rejects zip bombs before writing unbounded data.
    monkeypatch.setattr(built_package, "MAX_ARCHIVE_UNCOMPRESSED_BYTES", 1024)
    bomb_zip: Path = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(DEF_FILE, json.dumps({"Identifier": IDENTIFIER}))
        archive.writestr("ActionsScripts/Big.py", "a" * 4096)
    with (
        pytest.raises(BuildFailedError, match="uncompressed size exceeds"),
        built_package.stage_built_package(bomb_zip),
    ):
        pass

    # Entry count cap rejects archives with too many entries.
    monkeypatch.setattr(built_package, "MAX_ARCHIVE_ENTRIES", 2)
    with pytest.raises(BuildFailedError, match="too many archive entries"), built_package.stage_built_package(win_zip):
        pass


def test_v2_ambiguous_top_level_json_and_resource_path_integration_stripping(tmp_path: Path) -> None:
    ambiguous: Path = make_v2_package(tmp_path / "ambig")
    orig: Path = ambiguous / f"{IDENTIFIER}.json"
    alt_a: Path = ambiguous / "AAA_def.json"
    alt_b: Path = ambiguous / "ZZZ_def.json"
    alt_a.write_text(orig.read_text(encoding="utf-8"), encoding="utf-8")
    alt_b.write_text(orig.read_text(encoding="utf-8"), encoding="utf-8")
    orig.unlink()
    with pytest.raises(BuildFailedError, match=r"multiple top-level \.json files"):
        built_package.inspect_built_package(ambiguous)

    # V2 Integration resource paths are stripped and item IsCustom defaults to integration Custom.
    v2_dir: Path = make_v2_package(tmp_path / "res_path")
    int_json: Path = v2_dir / f"{IDENTIFIER}.json"
    int_data: dict[str, Any] = json.loads(int_json.read_text(encoding="utf-8"))
    int_data["Custom"] = False
    int_json.write_text(json.dumps(int_data), encoding="utf-8")

    act_json: Path = v2_dir / "Actions" / "Custom_Enrich.json"
    act_data: dict[str, Any] = json.loads(act_json.read_text(encoding="utf-8"))
    act_data["Integration"] = f"projects/p/locations/us/instances/i/integrations/{IDENTIFIER}"
    act_data.pop("Custom", None)
    act_data.pop("IsCustom", None)
    act_json.write_text(json.dumps(act_data), encoding="utf-8")

    with built_package.stage_built_package(v2_dir) as staged:
        def_data: dict[str, Any] = json.loads((staged / DEF_FILE).read_text(encoding="utf-8"))
        assert def_data["IsCustom"] is False
        assert "Custom" not in def_data
        action_data: dict[str, Any] = _actiondef(staged)
        assert action_data["IntegrationIdentifier"] == IDENTIFIER
        assert action_data["IsCustom"] is False
