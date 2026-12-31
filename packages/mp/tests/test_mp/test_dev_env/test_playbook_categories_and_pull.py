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

import json
import zipfile
from typing import TYPE_CHECKING
from unittest import mock

import pytest
import typer
from typer.testing import CliRunner

from mp.dev_env.sub_commands.playbook import categories, utils
from mp.dev_env.sub_commands.playbook import pull as pb_pull
from mp.dev_env.sub_commands.pull import pull_app

if TYPE_CHECKING:
    from pathlib import Path

    from mp.core.custom_types import SingleJson

runner: CliRunner = CliRunner()


@pytest.mark.parametrize(
    ("card", "expected"),
    [
        ({"playbookType": 1}, True),
        ({"playbookType": "1"}, True),
        ({"playbookType": "NESTED"}, True),
        ({"playbookType": "block"}, True),
        ({"type": "BLOCK"}, True),
        ({"playbookType": 0}, False),
        ({"playbookType": "REGULAR"}, False),
        ({"playbookType": True}, False),
        ({"playbookType": False}, False),
        ({}, False),
    ],
)
def test_is_block_card_variants(card: SingleJson, expected: bool) -> None:
    assert categories.is_block_card(card) is expected


@pytest.mark.parametrize(
    ("raw_name", "expected"),
    [
        ("IMPORT 1 - Case Triage", "Case Triage"),
        ("import 23 - Shared Block", "Shared Block"),
        ("IMPORT 2 - IMPORT 1 - Shared Block", "Shared Block"),
        ("Regular Playbook", "Regular Playbook"),
        ("IMPORT 2 - Nested - Name", "Nested - Name"),
    ],
)
def test_strip_import_prefix(raw_name: str, expected: str) -> None:
    assert categories.strip_import_prefix(raw_name) == expected


@pytest.mark.parametrize(
    ("raw_name", "expected_names", "expected"),
    [
        ("Copy of Shared Block", {"shared block"}, "Shared Block"),
        ("Copy of Shared Block - 2", {"shared block"}, "Shared Block"),
        ("Copy of Block - 2", {"block - 2"}, "Block - 2"),
        ("Copy of Dev Triage", {"copy of dev triage"}, "Copy of Dev Triage"),
        ("Copy of Dev Triage - 2", {"dev triage", "copy of dev triage"}, "Copy of Dev Triage"),
        ("IMPORT 1 - Copy of Dev Triage", {"copy of dev triage"}, "Copy of Dev Triage"),
        ("IMPORT 1 - Copy of Dev Triage - 2", {"dev triage", "copy of dev triage"}, "Copy of Dev Triage"),
        ("Copy of Copy of Dev Triage", {"copy of dev triage"}, "Copy of Dev Triage"),
        ("Copy of Unrelated", {"shared block"}, "Copy of Unrelated"),
    ],
)
def test_resolve_imported_canonical_name(raw_name: str, expected_names: set[str], expected: str) -> None:
    assert categories.resolve_imported_canonical_name(raw_name, expected_names) == expected


def test_filter_cards_by_folder_excludes_blocks_by_default() -> None:
    cards: list[SingleJson] = [
        {"name": "PB Alpha", "identifier": "id-a", "categoryName": "Staging Playbooks", "playbookType": 0},
        {"name": "PB Beta", "identifier": "id-b", "categoryName": "Dev", "playbookType": 0},
        {"name": "Shared Block", "identifier": "id-blk", "categoryName": "Staging Playbooks", "playbookType": 1},
    ]
    regular_only = categories.filter_cards_by_folder(cards, "staging playbooks")
    assert [c["identifier"] for c in regular_only] == ["id-a"]

    with_blocks = categories.filter_cards_by_folder(cards, "  STAGING PLAYBOOKS ", include_blocks=True)
    assert [c["identifier"] for c in with_blocks] == ["id-a", "id-blk"]


def test_resolve_or_create_category_existing_and_create() -> None:
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbook_categories.return_value = [
        {"id": True, "name": "Staging"},
        {"id": "12", "name": "Staging"},
    ]
    assert categories.resolve_or_create_category(api, "staging", create_if_missing=False) == (12, "Staging")
    api.create_playbook_category.assert_not_called()

    api.list_playbook_categories.return_value = []
    api.create_playbook_category.return_value = {"id": 99, "name": "New Folder"}
    assert categories.resolve_or_create_category(api, "New Folder", create_if_missing=True) == (99, "New Folder")
    api.create_playbook_category.assert_called_once_with("New Folder")


def test_resolve_or_create_category_missing_exits_when_not_creating() -> None:
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbook_categories.return_value = [{"id": 1, "name": "Default"}]
    with pytest.raises(typer.Exit) as exc_info:
        categories.resolve_or_create_category(api, "NonExistent", create_if_missing=False)
    assert exc_info.value.exit_code == 1


def test_find_card_by_name_or_id_and_ensure_unique_name() -> None:
    cards: list[SingleJson] = [
        {"name": "Case Triage", "identifier": "uuid-1"},
        {"name": "Alert Flow", "identifier": "uuid-2"},
    ]
    assert categories.find_card_by_name_or_id("uuid-2", cards)["name"] == "Alert Flow"
    assert categories.find_card_by_name_or_id("case triage", cards)["identifier"] == "uuid-1"
    with pytest.raises(typer.Exit):
        categories.find_card_by_name_or_id("Missing", cards)

    existing: set[str] = {"staging - flow", "staging - flow (2)"}
    assert categories.ensure_unique_name("Staging - Flow", existing) == "Staging - Flow (3)"
    assert categories.ensure_unique_name("Fresh Name", existing) == "Fresh Name"


def test_find_playbook_identifier_with_folder_and_case_insensitive_lookup() -> None:
    cards: list[SingleJson] = [
        {"name": "Case Flow", "identifier": "id-1", "categoryName": "Dev"},
        {"name": "Case Flow 2", "identifier": "id-2", "categoryName": "Staging"},
    ]
    assert utils.find_playbook_identifier("case flow", cards, folder="dev") == "id-1"
    assert utils.find_playbook_identifier("id-2", cards, folder="Staging") == "id-2"
    with pytest.raises(typer.Exit):
        utils.find_playbook_identifier("Case Flow", cards, folder="Staging")


def test_resolve_pull_targets_by_folder_and_empty_folder() -> None:
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbook_categories.return_value = [{"id": 3, "name": "Staging Playbooks"}]
    cards: list[SingleJson] = [
        {"name": "PB Alpha", "identifier": "id-a", "categoryName": "Staging Playbooks", "playbookType": 0},
        {"name": "Shared Block", "identifier": "id-blk", "categoryName": "Staging Playbooks", "playbookType": 1},
    ]
    resolve_targets = pb_pull._resolve_pull_targets  # ruff:ignore[private-member-access]
    targets = resolve_targets(api, playbook=None, folder="staging playbooks", installed_cards=cards)
    assert targets == [("PB Alpha", "id-a")]

    empty_targets = resolve_targets(api, playbook=None, folder="Staging Playbooks", installed_cards=[])
    assert empty_targets == []


def test_pull_playbook_cli_requires_playbook_or_folder() -> None:
    result = runner.invoke(pull_app, ["playbook"])
    assert result.exit_code == 1


def test_get_block_names_by_ids_exits_when_missing_block(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "broken_dir").mkdir()
    (tmp_path / "broken_dir" / "definition.yaml").write_text("not: valid: [", encoding="utf-8")
    with pytest.raises(typer.Exit) as exc_info:
        utils.get_block_names_by_ids({"missing-block-uuid"}, src=tmp_path)
    assert exc_info.value.exit_code == 1


def test_deconstruct_playbook_fallback_matches_by_id_or_name_and_exits_when_missing(tmp_path: Path) -> None:
    zip_path: Path = tmp_path / "export.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("Nested Block.json", json.dumps({"Definition": {"Identifier": "blk-id", "Name": "Nested Block"}}))
        zf.writestr("Main Flow.json", json.dumps({"Definition": {"Identifier": "pb-id", "Name": "Main Flow"}}))

    deconstruct_pb = pb_pull._deconstruct_playbook  # ruff:ignore[private-member-access]
    selected_names: list[str] = []

    def fake_deconstruct(built_file: Path, _dst: Path) -> Path:
        selected_names.append(built_file.name)
        return built_file

    with mock.patch.object(pb_pull.utils, "deconstruct_playbook", side_effect=fake_deconstruct):
        deconstruct_pb(zip_path, tmp_path / "out", "main flow", "pb-id")
        deconstruct_pb(zip_path, tmp_path / "out", "main flow", "")

    assert selected_names == ["main_flow.json", "main_flow.json"]

    with pytest.raises(typer.Exit) as exc_missing:
        deconstruct_pb(zip_path, tmp_path / "out", "Other Flow", "other-id")
    assert exc_missing.value.exit_code == 1

    empty_zip: Path = tmp_path / "empty.zip"
    with zipfile.ZipFile(empty_zip, "w"):
        pass
    with pytest.raises(typer.Exit) as exc_empty:
        deconstruct_pb(empty_zip, tmp_path / "out", "Main Flow", "pb-id")
    assert exc_empty.value.exit_code == 1
