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

"""Builders for already-built ("after-build") integration packages used by the `--built` tests.

The V1 package mirrors a customer custom integration exported from SOAR (with
quirks Content Hub certification would reject), and the V2 package mirrors a
Chronicle OnePlatform IDE export (PascalCase JSON with enum member names such
as `List` and `Password`, where `Name` usually equals `DisplayName` but may
hold a `projects/...` resource path).
"""

from __future__ import annotations

import json
import stat
import zipfile
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

IDENTIFIER: str = "mock_integration"
DISPLAY_NAME: str = "Mock Custom Integration"
ACTION_NAME: str = "Custom Enrich"
LONG_PARAM: str = "Target IP address (IPv4 / IPv6): the address that this very custom action will look up today"
V1_SCRIPT: str = "# custom enrich script\nprint('enrich')\n"
V2_SCRIPT: str = "# v2 custom enrich script\n"


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8", newline="\n")


def make_v1_package(parent: Path, folder: str = "MockCustom_v2") -> Path:
    """Create a SOAR V1 built folder whose name differs from its identifier."""
    root: Path = parent / folder
    write_json(
        root / f"Integration-{IDENTIFIER}.def",
        {
            "Identifier": IDENTIFIER,
            "DisplayName": DISPLAY_NAME,
            "IsCustom": False,
            "Version": 4.0,
            "IntegrationProperties": [{"PropertyName": "API Root", "PropertyType": 2, "IsMandatory": True}],
        },
    )
    write_json(
        root / "ActionsDefinitions" / "Custom_Enrich.actiondef",
        {
            "Name": ACTION_NAME,
            "Description": "",
            "IntegrationIdentifier": IDENTIFIER,
            "IsAsync": True,
            "IsCustom": False,
            "AiCategories": ["Totally Custom Category"],
            "Parameters": [
                {
                    "Name": LONG_PARAM,
                    "Description": "",
                    "IsMandatory": True,
                    "Type": 0,
                    "Value": "",
                    "DefaultValue": "1.1.1.1",
                },
                {
                    "Name": "Mode",
                    "IsMandatory": False,
                    "Type": 15,
                    "OptionalValues": ["fast", "full"],
                    "Value": None,
                    "DefaultValue": "fast",
                },
                {"Name": "Verbose", "IsMandatory": False, "Type": 1, "Value": True, "DefaultValue": False},
                {"Name": "Level", "Type": "DDL", "OptionalValues": ["low", "high"], "DefaultValue": "low"},
            ],
        },
    )
    (root / "ActionsScripts").mkdir()
    (root / "ActionsScripts" / "Custom_Enrich.py").write_text(V1_SCRIPT, encoding="utf-8", newline="\n")
    write_json(root / "Connectors" / "Feed.connectordef", {"Name": "Feed", "IsCustom": False})
    (root / "Managers").mkdir()
    (root / "Managers" / "CustomManager.py").write_text("# manager\n", encoding="utf-8", newline="\n")
    return root


def make_v2_package(parent: Path, folder: str = "custom_export", *, with_metadata: bool = True) -> Path:
    """Create a Chronicle OnePlatform V2 IDE export folder."""
    root: Path = parent / folder
    if with_metadata:
        write_json(root / "metadata.json", {"ExportVersion": 2})
    write_json(
        root / f"{IDENTIFIER}.json",
        {
            "Name": DISPLAY_NAME,
            "Identifier": IDENTIFIER,
            "DisplayName": DISPLAY_NAME,
            "Version": "3",
            "PythonVersion": "V3_11",
            "Custom": True,
            "Parameters": [
                {
                    "PropertyName": "API Key",
                    "DisplayName": "API Key",
                    "Mandatory": True,
                    "Type": "Password",
                    "DefaultValue": "k",
                },
                {"DisplayName": "Verify SSL", "Type": 0, "Value": True},
            ],
        },
    )
    write_json(
        root / "Actions" / "Custom_Enrich.json",
        {
            "Name": ACTION_NAME,
            "DisplayName": ACTION_NAME,
            "Description": "Enrich things",
            "Async": True,
            "Author": "Customer",
            "Parameters": [
                {
                    "DisplayName": "Mode",
                    "Name": "Mode",
                    "Mandatory": True,
                    "Type": "List",
                    "OptionalValues": ["fast", "full"],
                    "DefaultValue": "fast",
                },
                {"DisplayName": "Fields", "Type": "MultipleChoiceParameter", "DefaultValue": "a"},
                {"DisplayName": "Playbook", "Type": "WFS_Repository"},
            ],
        },
    )
    (root / "Actions" / "Custom_Enrich.py").write_text(V2_SCRIPT, encoding="utf-8", newline="\n")
    write_json(
        root / "Actions" / "Unnamed.json",
        {"Name": f"projects/p/locations/us/instances/i/integrations/{IDENTIFIER}/actions/13", "Parameters": []},
    )
    (root / "Actions" / "Unnamed.py").write_text("# unnamed\n", encoding="utf-8", newline="\n")
    write_json(
        root / "Connectors" / "Feed.json",
        {"DisplayName": "Feed", "Parameters": [{"DisplayName": "Max", "Type": "Int", "Mandatory": True}]},
    )
    (root / "Connectors" / "Feed.py").write_text("# connector\n", encoding="utf-8", newline="\n")
    write_json(root / "Jobs" / "Sync.json", {"DisplayName": "Sync", "Parameters": []})
    (root / "Jobs" / "Sync.py").write_text("# job\n", encoding="utf-8", newline="\n")
    (root / "Managers").mkdir()
    (root / "Managers" / "CustomManager.py").write_text("# manager\n", encoding="utf-8", newline="\n")
    return root


def zip_folder(folder: Path, zip_path: Path, *, wrap: str | None = None, macos_junk: bool = False) -> Path:
    """Zip a folder's contents at the archive root, or inside one `wrap` folder."""
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w") as archive:
        for file in sorted(p for p in folder.rglob("*") if p.is_file()):
            relative: str = file.relative_to(folder).as_posix()
            archive.write(file, f"{wrap}/{relative}" if wrap else relative)
        if macos_junk:
            archive.writestr("__MACOSX/._junk", b"junk")
    return zip_path


def zip_with_entry(zip_path: Path, name: str, *, symlink: bool = False) -> Path:
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr(f"Integration-{IDENTIFIER}.def", json.dumps({"Identifier": IDENTIFIER}))
        info: zipfile.ZipInfo = zipfile.ZipInfo(name)
        if symlink:
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "evil")
    return zip_path


def mark_encrypted(zip_path: Path) -> Path:
    """Set the "encrypted" flag on every entry, as a password-protected export would have."""
    data: bytearray = bytearray(zip_path.read_bytes())
    for signature, flag_offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        index: int = data.find(signature)
        while index != -1:
            data[index + flag_offset] |= 0x1
            index = data.find(signature, index + len(signature))
    zip_path.write_bytes(bytes(data))
    return zip_path


def snapshot(root: Path) -> dict[str, bytes]:
    """Map every file and folder under `root` (including `root`'s parent listing) to its content."""
    files: dict[str, bytes] = {
        p.relative_to(root.parent).as_posix(): (p.read_bytes() if p.is_file() else b"<dir>")
        for p in sorted(root.parent.rglob("*"))
    }
    return files


def read_zip_json(archive: zipfile.ZipFile, name: str) -> Any:  # ruff:ignore[any-type]
    return json.loads(archive.read(name))
