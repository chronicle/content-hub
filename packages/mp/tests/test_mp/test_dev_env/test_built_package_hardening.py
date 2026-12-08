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

"""Hardening tests for built packages: unsafe identifiers, V2 field fidelity, `--src` precedence, and bad archives."""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path
from typing import Any

import pytest

import mp.core.file_utils
from mp.core.data_models.integrations.action.parameter import ActionParamType
from mp.dev_env import built_package, local_resolution
from mp.dev_env.errors import BuildFailedError, IntegrationNotFoundError
from mp.dev_env.sub_commands.integration import utils as integration_utils

from .built_packages import (
    IDENTIFIER,
    make_v1_package,
    make_v2_package,
    mark_encrypted,
    snapshot,
    write_json,
    zip_folder,
)

DEF_FILE: str = f"Integration-{IDENTIFIER}.def"
MIB: int = 1024 * 1024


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


def _v1_with_identifier(parent: Path, identifier: str) -> Path:
    root: Path = make_v1_package(parent, "evil_pkg")
    write_json(root / DEF_FILE, {"Identifier": identifier, "DisplayName": "Evil"})
    return root


@pytest.mark.parametrize("identifier", ["../../evil", "/abs/evil", "..", "a/b", "a\\b", ".hidden", "bad\x00id"])
def test_unsafe_package_identifiers_are_rejected_in_folders_zips_and_v2_exports(
    tmp_path: Path, identifier: str
) -> None:
    v1: Path = _v1_with_identifier(tmp_path / "user", identifier)
    archive: Path = zip_folder(v1, tmp_path / "user" / "evil.zip")
    v2: Path = make_v2_package(tmp_path / "user", "evil_v2")
    definition: Path = v2 / f"{IDENTIFIER}.json"
    write_json(definition, {**json.loads(definition.read_text(encoding="utf-8")), "Identifier": identifier})
    before: dict[str, bytes] = snapshot(tmp_path / "user")

    for package in (v1, archive, v2):
        with pytest.raises(BuildFailedError, match="unsafe integration Identifier"):
            built_package.inspect_built_package(package)
        with (
            pytest.raises(BuildFailedError, match="unsafe integration Identifier"),
            built_package.stage_built_package(package),
        ):
            pass
    assert snapshot(tmp_path / "user") == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["user"]


def test_upload_zip_uses_fixed_names_even_for_an_unvalidated_absolute_identifier(tmp_path: Path) -> None:
    victim: Path = tmp_path / "victim" / "autostart"
    v1: Path = _v1_with_identifier(tmp_path / "user", str(victim))
    work: Path = tmp_path / "work"
    work.mkdir()

    zip_path: Path = built_package.prepare_upload_zip(v1, work, custom=True)

    assert zip_path == work / "package.zip"
    assert sorted(p.name for p in work.iterdir()) == ["package", "package.zip"]
    assert not (tmp_path / "victim").exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["user", "work"]


def _rich_v2_export(parent: Path, python_version: object) -> Path:
    root: Path = parent / "rich_export"
    write_json(root / "metadata.json", {"ExportVersion": 2})
    write_json(
        root / f"{IDENTIFIER}.json",
        {
            "Name": "Rich",
            "Identifier": IDENTIFIER,
            "DisplayName": "Rich",
            "PythonVersion": python_version,
            "Parameters": [
                {"PropertyName": "ApiRoot", "DisplayName": "API Root Label", "Type": "String", "Mandatory": True},
                {"PropertyName": "Secret", "DisplayName": "Secret", "Type": "Password"},
                {"propertyName": "Port", "displayName": "Port Number", "type": "Int"},
                {"DisplayName": "Only Display", "Type": "Boolean"},
                {"Name": "projects/p/integrations/x/parameters/1", "DisplayName": "Resource Named", "Type": "Values"},
                {"PropertyName": "Filters", "Type": "FilterList"},
                {"PropertyName": "Hosts", "Type": "ValuesAsSemiColonSeperatedString"},
                {"PropertyName": "Choices", "Type": "MultiValuesSelection"},
                {"PropertyName": "Raw", "Type": 12},
            ],
        },
    )
    write_json(
        root / "Actions" / "Poll.json",
        {
            "Name": "Poll",
            "DisplayName": "Poll",
            "Async": True,
            "AsyncPollingIntervalSeconds": 30,
            "AsyncTotalTimeoutSeconds": 600,
            "DynamicResults": [
                {"ResultName": "JsonResult", "DisplayResult": True},
                {"ResultName": "Kept", "ShowResult": False, "DisplayResult": True},
            ],
            "Parameters": [
                {"Name": "Mode", "DisplayName": "Mode", "Type": "List", "OptionalValues": ["a", "b"]},
                {"Name": "Token", "DisplayName": "Token", "Type": "Password"},
                {"Name": "Text", "DisplayName": "Text", "Type": "String"},
            ],
        },
    )
    (root / "Actions" / "Poll.py").write_text("# poll\n", encoding="utf-8")
    write_json(
        root / "Connectors" / "Feed.json",
        {
            "DisplayName": "Feed",
            "ConnectorRulesSupported": True,
            "Rules": [
                {"DisplayName": "blocked.example", "Type": "BlockList"},
                {"DisplayName": "allowed.example", "Type": "AllowList"},
                {"RuleName": "kept", "RuleType": 1},
            ],
            "Parameters": [
                {"DisplayName": "Max", "Type": "NumericalValues", "Mandatory": True, "Mode": "Script"},
                {"DisplayName": "Verbose", "Type": "Boolean", "Mandatory": True},
                {"DisplayName": "Lists", "Type": "ValuesList", "Mandatory": False, "Mode": "Connectivity"},
                {"DisplayName": "Pinned", "Type": "String", "Mandatory": True, "IsAdvanced": True},
            ],
        },
    )
    (root / "Connectors" / "Feed.py").write_text("# feed\n", encoding="utf-8")
    write_json(
        root / "Jobs" / "Sync.json",
        {
            "DisplayName": "Sync",
            "Parameters": [{"DisplayName": "Days", "Type": "Int"}, {"Type": "MultiValuesSelection"}],
        },
    )
    (root / "Jobs" / "Sync.py").write_text("# sync\n", encoding="utf-8")
    return root


@pytest.mark.parametrize(
    ("python_version", "expected"),
    [("V2_7", 1), ("V3_7", 2), ("V3_11", 3), ("2.7", 1), ("3.7", 2), ("3.11", 3), (None, 3), (0, 0), (1, 1), (2, 2)],
)
def test_v2_python_version_follows_the_wire_enum(tmp_path: Path, python_version: object, expected: int) -> None:
    with built_package.stage_built_package(_rich_v2_export(tmp_path, python_version)) as staged:
        assert json.loads((staged / DEF_FILE).read_text())["PythonVersion"] == expected


def test_v2_fields_map_like_the_backend_mappers(tmp_path: Path) -> None:
    with built_package.stage_built_package(_rich_v2_export(tmp_path, "V3_11")) as staged:
        definition: dict[str, Any] = json.loads((staged / DEF_FILE).read_text())
        assert [
            (p["PropertyName"], p["PropertyDisplayName"], p["PropertyType"])
            for p in definition["IntegrationProperties"]
        ] == [
            ("ApiRoot", "API Root Label", 2),
            ("Secret", "Secret", 3),
            ("Port", "Port Number", 1),
            ("Only Display", "Only Display", 0),
            ("Resource Named", "Resource Named", 9),
            ("Filters", "Filters", 13),
            ("Hosts", "Hosts", 10),
            ("Choices", "Choices", 11),
            ("Raw", "Raw", 12),
        ]
        assert definition["IntegrationProperties"][0]["IsMandatory"] is True

        action: dict[str, Any] = json.loads((staged / "ActionsDefinitions" / "Poll.actiondef").read_text())
        assert (action["AsyncPollingIntervalInSeconds"], action["TotalIntervalTimeoutForAsyncInSeconds"]) == (30, 600)
        assert "AsyncPollingIntervalSeconds" not in action
        assert "AsyncTotalTimeoutSeconds" not in action
        assert action["DynamicResultsMetadata"] == [
            {"ResultName": "JsonResult", "ShowResult": True},
            {"ResultName": "Kept", "ShowResult": False, "DisplayResult": True},
        ]
        assert [p["Type"] for p in action["Parameters"]] == [
            ActionParamType.DDL.value,
            ActionParamType.PASSWORD.value,
            ActionParamType.STRING.value,
        ]

        connector: dict[str, Any] = json.loads((staged / "Connectors" / "Feed.connectordef").read_text())
        assert connector["IsConnectorRulesSupported"] is True
        assert connector["Rules"] == [
            {"RuleName": "blocked.example", "RuleType": 1},
            {"RuleName": "allowed.example", "RuleType": 0},
            {"RuleName": "kept", "RuleType": 1},
        ]
        assert [
            (p["Name"], p["Type"], p["IsMandatory"], p["IsAdvanced"], p["Mode"]) for p in connector["Parameters"]
        ] == [
            ("Max", 14, True, False, 2),
            ("Verbose", 0, False, False, 0),
            ("Lists", 9, False, True, 1),
            ("Pinned", 2, True, True, 0),
        ]

        job: dict[str, Any] = json.loads((staged / "Jobs" / "Sync.jobdef").read_text())
        assert (job["Name"], job["Integration"], job["RunIntervalInSeconds"]) == ("Sync", IDENTIFIER, 3600)
        assert [p["Type"] for p in job["Parameters"]] == [1, 11]
        assert (staged / "JobsScrips" / "Sync.py").read_text() == "# sync\n"


def test_explicit_src_parent_never_falls_back_to_the_repository(
    tmp_path: Path, repo_roots: tuple[Path, Path], non_built_integration: Path
) -> None:
    content, _ = repo_roots
    repo_copy: Path = Path(shutil.copytree(non_built_integration, content / "third_party" / "community" / IDENTIFIER))
    exports: Path = tmp_path / "exports"
    exports.mkdir()

    with pytest.raises(IntegrationNotFoundError, match=r"not found in --src .*exports") as missing:
        local_resolution.resolve_local_integration(IDENTIFIER, src=exports, custom=False)
    assert "local repository" not in missing.value.message

    archive: Path = zip_folder(make_v1_package(tmp_path / "raw"), exports / "CustomerExport.zip")
    for name in (IDENTIFIER, "MockIntegration", "CustomerExport"):
        assert local_resolution.resolve_local_integration(
            name, src=exports, custom=False
        ) == local_resolution.LocalIntegration(path=archive, identifier=IDENTIFIER, built=True)

    archive.unlink()
    built_folder: Path = make_v1_package(exports, IDENTIFIER)
    assert local_resolution.resolve_local_integration(
        IDENTIFIER, src=exports, custom=False
    ) == local_resolution.LocalIntegration(path=built_folder, identifier=IDENTIFIER, built=True)

    # A non-built folder in --src matched by identifier wins, and deploy maps its name back to it.
    source: Path = Path(shutil.copytree(non_built_integration, exports / "customer_folder"))
    local: local_resolution.LocalIntegration = local_resolution.resolve_local_integration(
        IDENTIFIER, src=exports, custom=False
    )
    assert local == local_resolution.LocalIntegration(path=source, identifier=IDENTIFIER)
    assert integration_utils.get_integration_path(local.path.name, src=exports) == source

    # Without --src the repository copy still resolves; --src at a source folder explains itself.
    assert local_resolution.resolve_local_integration(IDENTIFIER, src=None, custom=False).path == repo_copy
    with pytest.raises(IntegrationNotFoundError, match="pass its parent folder"):
        local_resolution.resolve_local_integration(IDENTIFIER, src=source, custom=False)
    with pytest.raises(IntegrationNotFoundError, match="is not a folder"):
        local_resolution.resolve_local_integration(IDENTIFIER, src=exports / "missing", custom=False)


def test_zip_inspection_reads_definitions_in_memory_and_skips_unrelated_archives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent: Path = tmp_path / "exports"
    make_v1_package(parent)
    with zipfile.ZipFile(parent / "unrelated.zip", "w", zipfile.ZIP_DEFLATED) as unrelated:
        unrelated.writestr("big.bin", b"\0" * (20 * MIB))
    with zipfile.ZipFile(parent / "huge_def.zip", "w", zipfile.ZIP_DEFLATED) as huge:
        huge.writestr("Integration-Huge.def", b" " * (11 * MIB) + b"{}")

    def _no_extract(*_args: object, **_kwargs: object) -> None:
        msg: str = "inspection must not extract archives"
        raise AssertionError(msg)

    monkeypatch.setattr(zipfile.ZipFile, "extractall", _no_extract)
    monkeypatch.setattr(zipfile.ZipFile, "extract", _no_extract)

    found: local_resolution.LocalIntegration = local_resolution.resolve_local_integration(
        IDENTIFIER, src=parent, custom=False
    )
    assert found.path == parent / "MockCustom_v2"
    with pytest.raises(IntegrationNotFoundError, match=r"unrelated\.zip is not an already-built"):
        built_package.inspect_built_package(parent / "unrelated.zip")
    with pytest.raises(BuildFailedError, match="larger than 10 MiB"):
        built_package.inspect_built_package(parent / "huge_def.zip")


@pytest.mark.parametrize("layout", ["empty", "two_folders", "no_definition"])
def test_unusable_zips_name_the_users_archive_not_a_temp_folder(tmp_path: Path, layout: str) -> None:
    archive: Path = tmp_path / f"{layout}.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        if layout == "two_folders":
            handle.writestr(f"one/{DEF_FILE}", json.dumps({"Identifier": IDENTIFIER}))
            handle.writestr(f"two/{DEF_FILE}", json.dumps({"Identifier": IDENTIFIER}))
        elif layout == "no_definition":
            handle.writestr("pkg/readme.txt", "hello")

    for check in (built_package.inspect_built_package, _stage):
        with pytest.raises(IntegrationNotFoundError) as error:
            check(archive)
        assert archive.name in error.value.message
        assert "mp_" not in error.value.message


def _stage(package: Path) -> None:
    with built_package.stage_built_package(package):
        pass


def test_encrypted_colliding_and_multi_definition_archives_fail_as_build_errors(tmp_path: Path) -> None:
    encrypted: Path = mark_encrypted(zip_folder(make_v1_package(tmp_path / "raw"), tmp_path / "locked.zip"))
    with pytest.raises(BuildFailedError, match=r"locked\.zip.*encrypted"):
        built_package.inspect_built_package(encrypted)
    with pytest.raises(BuildFailedError, match="encrypted"), built_package.stage_built_package(encrypted):
        pass

    colliding: Path = tmp_path / "collide.zip"
    with zipfile.ZipFile(colliding, "w") as handle:
        handle.writestr(DEF_FILE, json.dumps({"Identifier": IDENTIFIER}))
        handle.writestr("Managers", "a file")
        handle.writestr("Managers/x.py", "# x\n")
    assert built_package.inspect_built_package(colliding).identifier == IDENTIFIER
    with pytest.raises(BuildFailedError, match=r"collide\.zip"), built_package.stage_built_package(colliding):
        pass

    doubled: Path = tmp_path / "doubled.zip"
    with zipfile.ZipFile(doubled, "w") as handle:
        handle.writestr(DEF_FILE, json.dumps({"Identifier": IDENTIFIER}))
        handle.writestr("Integration-Other.def", json.dumps({"Identifier": "Other"}))
    with pytest.raises(BuildFailedError, match="more than one integration definition"):
        built_package.inspect_built_package(doubled)


def test_symlinks_and_non_utf8_scripts_fail_as_build_errors(tmp_path: Path) -> None:
    dangling: Path = make_v1_package(tmp_path / "user", "dangling")
    (dangling / "Managers" / "gone.py").symlink_to(tmp_path / "does_not_exist.py")
    outside: Path = tmp_path / "secret.txt"
    outside.write_text("not part of the package", encoding="utf-8")
    linked: Path = make_v1_package(tmp_path / "user", "linked")
    (linked / "Managers" / "secret.py").symlink_to(outside)
    for package, entry in ((dangling, "Managers/gone.py"), (linked, "Managers/secret.py")):
        with (
            pytest.raises(BuildFailedError, match=f"Refusing to stage {package.name}: {entry} is a symlink"),
            built_package.stage_built_package(package),
        ):
            pytest.fail("A package folder with symlinks must not be staged.")

    latin: Path = make_v1_package(tmp_path / "user", "latin")
    (latin / "ActionsScripts" / "Custom_Enrich.py").write_bytes(b"# caf\xe9\n")
    before: dict[str, bytes] = snapshot(latin)
    with (
        pytest.raises(BuildFailedError, match=r"ActionsScripts/Custom_Enrich\.py in latin is not valid UTF-8"),
        built_package.stage_built_package(latin),
    ):
        pytest.fail("A package with a non-UTF-8 action script must not be staged.")
    assert snapshot(latin) == before

    # The same check runs on V2 exports (normalized to V1) and `.zip` packages before anything is uploaded.
    v2: Path = make_v2_package(tmp_path / "v2user", "latin_v2")
    (v2 / "Actions" / "Custom_Enrich.py").write_bytes(b"# \xff\xfe\n")
    archive: Path = zip_folder(latin, tmp_path / "latin.zip")
    for package, script in ((v2, "Actions/Custom_Enrich.py"), (archive, "ActionsScripts/Custom_Enrich.py")):
        with (
            pytest.raises(BuildFailedError, match=f"{script} in {package.name} is not valid UTF-8"),
            built_package.stage_built_package(package),
        ):
            pytest.fail("A package with a non-UTF-8 action script must not be staged.")

    # Non-action files (managers, connectors) are uploaded as-is.
    managers: Path = make_v1_package(tmp_path / "user", "latin_manager")
    (managers / "Managers" / "CustomManager.py").write_bytes(b"# caf\xe9\n")
    with built_package.stage_built_package(managers) as staged:
        assert (staged / "Managers" / "CustomManager.py").read_bytes() == b"# caf\xe9\n"


@pytest.mark.parametrize("version", ["nan", "NaN", "inf", "-Infinity", "not a number", None])
def test_v2_non_finite_or_invalid_versions_fall_back_to_the_default(tmp_path: Path, version: object) -> None:
    v2: Path = make_v2_package(tmp_path / "user")
    definition: Path = v2 / f"{IDENTIFIER}.json"
    data: dict[str, Any] = json.loads(definition.read_text(encoding="utf-8"))
    data["Version"] = version
    definition.write_text(json.dumps(data), encoding="utf-8")

    with built_package.stage_built_package(v2) as staged:
        text: str = (staged / DEF_FILE).read_text(encoding="utf-8")
        assert json.loads(text)["Version"] == built_package.DEFAULT_VERSION
        assert "NaN" not in text
        assert "Infinity" not in text
