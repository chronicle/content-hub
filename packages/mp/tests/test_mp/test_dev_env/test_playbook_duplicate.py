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

import base64
import io
import json
import zipfile
from typing import TYPE_CHECKING
from unittest import mock

import pytest
import typer
from typer.testing import CliRunner

from mp.dev_env.sub_commands.playbook import duplicate_ops, workflow_ops
from mp.dev_env.typer_app import dev_env_app

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson

runner: CliRunner = CliRunner()


def _make_sample_built_playbook_dict(
    *,
    wf_id: str,
    name: str,
    is_block: bool = False,
    nested_block_id: str | None = None,
) -> SingleJson:
    steps: list[SingleJson] = []
    if nested_block_id is not None:
        steps.append(
            {
                "Identifier": "step-block-1",
                "OriginalStepIdentifier": "step-block-1",
                "ParentWorkflowIdentifier": wf_id,
                "ParentStepIdentifiers": [],
                "ParentStepIdentifier": "",
                "InstanceName": "Enrich IOC Block",
                "Name": "Enrich IOC Block",
                "ActionProvider": "Flow",
                "ActionName": "NestedAction",
                "Type": 5,
                "Integration": "Siemplify",
                "Parameters": [
                    {
                        "ParentStepIdentifier": "step-block-1",
                        "ParentWorkflowIdentifier": wf_id,
                        "Name": "NestedWorkflowIdentifier",
                        "Value": nested_block_id,
                        "DefaultValue": nested_block_id,
                    }
                ],
                "ParallelActions": [],
            }
        )
    return {
        "CategoryName": "Default",
        "Definition": {
            "Identifier": wf_id,
            "IsEnable": False,
            "Name": name,
            "OriginalWorkflowIdentifier": wf_id,
            "PlaybookType": 1 if is_block else 0,
            "ExecutionScope": 0 if is_block else 2,
            "Steps": steps,
            "Triggers": [
                {
                    "Identifier": "trig-1",
                    "DefinitionIdentifier": wf_id,
                    "WorkflowName": name,
                    "Type": 11,
                }
            ],
        },
    }


def _zip_docs_b64(docs: list[tuple[str, SingleJson]]) -> str:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for fname, doc in docs:
            zf.writestr(fname, json.dumps(doc))
    return base64.b64encode(buf.getvalue()).decode()


def test_duplicate_playbook_with_block_duplication_rekeys_all_ids() -> None:
    pb_doc = _make_sample_built_playbook_dict(wf_id="pb-1", name="Dev Triage", nested_block_id="blk-1")
    blk_doc = _make_sample_built_playbook_dict(wf_id="blk-1", name="Enrich IOC Block", is_block=True)
    blob_b64: str = _zip_docs_b64([("Dev Triage.json", pb_doc), ("Enrich IOC Block.json", blk_doc)])

    uploaded_zips: list[bytes] = []
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.side_effect = [
        [
            {"name": "Dev Triage", "identifier": "pb-1", "categoryName": "Dev", "playbookType": 0},
            {"name": "Enrich IOC Block", "identifier": "blk-1", "playbookType": 1},
        ],
        [
            {"name": "Dev Triage", "identifier": "pb-1", "categoryName": "Dev", "playbookType": 0},
            {"name": "Enrich IOC Block", "identifier": "blk-1", "playbookType": 1},
            {"name": "Staging - Dev Triage", "identifier": "pb-dup-1", "categoryName": "Imported", "playbookType": 0},
            {"name": "Staging - Enrich IOC Block", "identifier": "blk-dup-1", "playbookType": 1},
        ],
    ]
    api.list_playbook_categories.return_value = [{"id": 9, "name": "Staging"}]
    api.download_playbook.return_value = {"blob": blob_b64}
    api.upload_playbook.side_effect = lambda p: uploaded_zips.append(p.read_bytes()) or {}
    api.get_playbook_full_info.return_value = {"id": 50, "identifier": "pb-dup-1", "isEnabled": False}

    opts = duplicate_ops.PlaybookDuplicateOptions(
        playbook="Dev Triage",
        target_folder="Staging",
        duplicate_blocks=True,
        enable=True,
    )
    res: SingleJson = duplicate_ops.duplicate_playbook_on_soar(api, opts)
    assert res["playbook_name"] == "Staging - Dev Triage"
    assert res["playbook_identifiers"] == ["pb-dup-1"]
    assert res["duplicated_blocks"] == ["Staging - Enrich IOC Block"]
    assert res["replaced"] is False
    api.move_playbooks_to_category.assert_called_once_with(9, ["pb-dup-1"])
    api.save_playbook_definition.assert_called_once()

    with zipfile.ZipFile(io.BytesIO(uploaded_zips[0]), "r") as zf:
        assert set(zf.namelist()) == {"Staging - Dev Triage.json", "Staging - Enrich IOC Block.json"}
        dup_pb = json.loads(zf.read("Staging - Dev Triage.json").decode("utf-8"))
        dup_blk = json.loads(zf.read("Staging - Enrich IOC Block.json").decode("utf-8"))
        new_pb_id = dup_pb["Definition"]["Identifier"]
        new_blk_id = dup_blk["Definition"]["Identifier"]
        new_step_id = dup_pb["Definition"]["Steps"][0]["Identifier"]
        assert new_blk_id != "blk-1"
        assert new_pb_id != "pb-1"
        assert dup_pb["Definition"]["Triggers"][0]["DefinitionIdentifier"] == new_pb_id
        assert dup_pb["Definition"]["Triggers"][0]["WorkflowName"] == "Staging - Dev Triage"
        param = dup_pb["Definition"]["Steps"][0]["Parameters"][0]
        assert param["Value"] == new_blk_id
        assert param["ParentStepIdentifier"] == new_step_id
        assert param["ParentWorkflowIdentifier"] == new_pb_id


def test_duplicate_playbook_without_duplicate_blocks_preserves_original_block_link() -> None:
    pb_doc = _make_sample_built_playbook_dict(wf_id="pb-1", name="Dev Triage", nested_block_id="blk-1")
    blk_doc = _make_sample_built_playbook_dict(wf_id="blk-1", name="Enrich IOC Block", is_block=True)
    blob_b64: str = _zip_docs_b64([("Dev Triage.json", pb_doc), ("Enrich IOC Block.json", blk_doc)])

    uploaded_zips: list[bytes] = []
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.side_effect = [
        [{"name": "Dev Triage", "identifier": "pb-1", "categoryName": "Dev", "playbookType": 0}],
        [
            {"name": "Dev Triage", "identifier": "pb-1", "categoryName": "Dev", "playbookType": 0},
            {"name": "Copy of Dev Triage", "identifier": "pb-dup-2", "playbookType": 0},
        ],
    ]
    api.list_playbook_categories.return_value = [{"id": 1, "name": "Dev"}]
    api.download_playbook.return_value = {"blob": blob_b64}
    api.upload_playbook.side_effect = lambda p: uploaded_zips.append(p.read_bytes()) or {}

    opts = duplicate_ops.PlaybookDuplicateOptions(playbook="Dev Triage", duplicate_blocks=False)
    res: SingleJson = duplicate_ops.duplicate_playbook_on_soar(api, opts)
    assert res["playbook_name"] == "Copy of Dev Triage"
    assert res["duplicated_blocks"] == []

    with zipfile.ZipFile(io.BytesIO(uploaded_zips[0]), "r") as zf:
        assert zf.namelist() == ["Copy of Dev Triage.json"]
        dup_pb = json.loads(zf.read("Copy of Dev Triage.json").decode("utf-8"))
        assert dup_pb["Definition"]["Steps"][0]["Parameters"][0]["Value"] == "blk-1"


def test_duplicate_playbook_replace_updates_existing_staging_playbook_and_block_in_place() -> None:
    pb_doc = _make_sample_built_playbook_dict(wf_id="pb-dev", name="Dev Triage", nested_block_id="blk-dev")
    blk_doc = _make_sample_built_playbook_dict(wf_id="blk-dev", name="Enrich IOC Block", is_block=True)
    blob_b64: str = _zip_docs_b64([("Dev Triage.json", pb_doc), ("Enrich IOC Block.json", blk_doc)])

    before_cards: list[SingleJson] = [
        {"name": "Dev Triage", "identifier": "pb-dev", "categoryName": "Dev", "playbookType": 0},
        {"name": "Enrich IOC Block", "identifier": "blk-dev", "playbookType": 1},
        {"name": "Staging - Dev Triage", "identifier": "pb-stg-orig", "categoryName": "Staging", "playbookType": 0},
        {"name": "Staging - Enrich IOC Block", "identifier": "blk-stg-orig", "playbookType": 1},
    ]
    after_cards: list[SingleJson] = [
        *before_cards,
        {"name": "IMPORT 1 - Staging - Dev Triage", "identifier": "pb-stg-tmp", "playbookType": 0},
        {"name": "IMPORT 1 - Staging - Enrich IOC Block", "identifier": "blk-stg-tmp", "playbookType": 1},
    ]
    full_infos: dict[str, SingleJson] = {
        "blk-stg-orig": {"id": 10, "identifier": "blk-stg-orig", "name": "Staging - Enrich IOC Block", "steps": []},
        "blk-stg-tmp": {
            "id": 20,
            "identifier": "blk-stg-tmp",
            "name": "IMPORT 1 - Staging - Enrich IOC Block",
            "description": "Updated block v2",
            "steps": [],
        },
        "pb-stg-orig": {
            "id": 11,
            "identifier": "pb-stg-orig",
            "name": "Staging - Dev Triage",
            "categoryId": 9,
            "categoryName": "Staging",
            "isEnabled": False,
        },
        "pb-stg-tmp": {
            "id": 21,
            "identifier": "pb-stg-tmp",
            "name": "IMPORT 1 - Staging - Dev Triage",
            "steps": [
                {
                    "id": 300,
                    "parameters": [
                        {"name": "NestedWorkflowIdentifier", "value": "blk-stg-tmp", "defaultValue": "blk-stg-tmp"}
                    ],
                }
            ],
        },
    }

    uploaded_zips: list[bytes] = []
    saved_defs: list[SingleJson] = []
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.side_effect = [before_cards, after_cards]
    api.list_playbook_categories.return_value = [{"id": 9, "name": "Staging"}]
    api.download_playbook.return_value = {"blob": blob_b64}
    api.upload_playbook.side_effect = lambda p: uploaded_zips.append(p.read_bytes()) or {}
    api.get_playbook_full_info.side_effect = lambda wf_id: full_infos[wf_id]
    api.save_playbook_definition.side_effect = lambda d: saved_defs.append(d) or d

    opts = duplicate_ops.PlaybookDuplicateOptions(
        playbook="Dev Triage",
        target_folder="Staging",
        duplicate_blocks=True,
        enable=True,
        replace=True,
    )
    res: SingleJson = duplicate_ops.duplicate_playbook_on_soar(api, opts)

    # Preserves deterministic names (no " (2)" suffix) and original staging UUIDs
    assert res["playbook_name"] == "Staging - Dev Triage"
    assert res["playbook_identifiers"] == ["pb-stg-orig"]
    assert res["duplicated_blocks"] == ["Staging - Enrich IOC Block"]
    assert res["replaced"] is True

    by_id = {d["identifier"]: d for d in saved_defs}
    assert by_id["blk-stg-orig"]["description"] == "Updated block v2"
    assert by_id["pb-stg-orig"]["isEnabled"] is True
    assert by_id["pb-stg-orig"]["steps"][0]["parameters"][0]["value"] == "blk-stg-orig"
    assert api.delete_playbooks.call_args_list == [mock.call(["pb-stg-tmp"]), mock.call(["blk-stg-tmp"])]


def test_duplicate_playbook_replace_with_copy_of_name_does_not_overwrite_source() -> None:
    pb_doc = _make_sample_built_playbook_dict(wf_id="pb-src", name="Dev Triage")
    blob_b64: str = _zip_docs_b64([("Dev Triage.json", pb_doc)])

    before_cards: list[SingleJson] = [
        {"name": "Dev Triage", "identifier": "pb-src", "categoryName": "Dev", "playbookType": 0},
        {"name": "Copy of Dev Triage", "identifier": "pb-copy-orig", "categoryName": "Dev", "playbookType": 0},
    ]
    after_cards: list[SingleJson] = [
        *before_cards,
        {"name": "IMPORT 1 - Copy of Dev Triage", "identifier": "pb-copy-tmp", "playbookType": 0},
    ]
    full_infos: dict[str, SingleJson] = {
        "pb-copy-orig": {"id": 12, "identifier": "pb-copy-orig", "name": "Copy of Dev Triage", "steps": []},
        "pb-copy-tmp": {"id": 22, "identifier": "pb-copy-tmp", "name": "IMPORT 1 - Copy of Dev Triage", "steps": []},
    }
    saved_defs: list[SingleJson] = []
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.side_effect = [before_cards, after_cards]
    api.list_playbook_categories.return_value = [{"id": 1, "name": "Dev"}]
    api.download_playbook.return_value = {"blob": blob_b64}
    api.upload_playbook.return_value = {}
    api.get_playbook_full_info.side_effect = lambda wf_id: full_infos[wf_id]
    api.save_playbook_definition.side_effect = lambda d: saved_defs.append(d) or d

    opts = duplicate_ops.PlaybookDuplicateOptions(playbook="Dev Triage", replace=True)
    res: SingleJson = duplicate_ops.duplicate_playbook_on_soar(api, opts)
    assert res["playbook_name"] == "Copy of Dev Triage"
    assert res["playbook_identifiers"] == ["pb-copy-orig"]
    assert res["replaced"] is True
    assert [d["identifier"] for d in saved_defs] == ["pb-copy-orig"]
    api.delete_playbooks.assert_called_once_with(["pb-copy-tmp"])


def test_duplicate_playbook_replace_blocks_self_replacement() -> None:
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.return_value = [
        {"name": "Dev Triage", "identifier": "pb-dev", "categoryName": "Dev", "playbookType": 0}
    ]
    api.list_playbook_categories.return_value = [{"id": 1, "name": "Dev"}]

    opts = duplicate_ops.PlaybookDuplicateOptions(playbook="Dev Triage", new_name="dev triage", replace=True)
    with pytest.raises(typer.Exit) as exc_info:
        duplicate_ops.duplicate_playbook_on_soar(api, opts)
    assert exc_info.value.exit_code == 1
    api.download_playbook.assert_not_called()


def test_split_exported_playbook_docs_raises_when_main_missing() -> None:
    blob = base64.b64decode(_zip_docs_b64([("other.json", {"Definition": {"Identifier": "x", "Name": "Other"}})]))
    with pytest.raises(ValueError, match="did not contain main definition"):
        workflow_ops.split_exported_playbook_docs(blob, "missing-id", "Missing PB")


def test_rekey_remaps_branch_conditions_multiparent_and_widgets() -> None:
    doc: SingleJson = {
        "WidgetTemplates": [
            {"Title": "W1", "StepIdentifier": "s-cond", "BlockStepIdentifier": "s-blk"},
        ],
        "OverviewTemplatesDetails": [
            {
                "OverviewTemplate": {
                    "PlaybookDefinitionIdentifier": "old-pb",
                    "Widgets": [{"Title": "W1", "StepIdentifier": "s-cond"}],
                }
            }
        ],
        "Definition": {
            "Identifier": "old-pb",
            "OriginalWorkflowIdentifier": "old-pb",
            "Name": "Old PB",
            "IsEnable": True,
            "OverviewTemplates": [
                {
                    "PlaybookDefinitionIdentifier": "old-pb",
                    "Widgets": [{"Title": "W1", "StepIdentifier": "s-cond"}],
                }
            ],
            "Steps": [
                {"Identifier": "s-cond", "OriginalStepIdentifier": "s-cond", "ParentWorkflowIdentifier": "old-pb"},
                {"Identifier": "s-blk", "OriginalStepIdentifier": "s-blk", "ParentWorkflowIdentifier": "old-pb"},
                {
                    "Identifier": "s-join",
                    "OriginalStepIdentifier": "s-join",
                    "ParentWorkflowIdentifier": "old-pb",
                    "ParentStepIdentifier": "s-cond;s-blk",
                    "ParentStepIdentifiers": ["s-cond", "s-blk"],
                    "PreviousResultCondition": json.dumps({"s-cond": "1"}),
                },
            ],
            "Triggers": [],
        },
    }
    workflow_ops.rekey_built_workflow_definition(doc, new_id="new-pb", new_name="New PB")
    steps: list[SingleJson] = doc["Definition"]["Steps"]
    new_cond_id: str = steps[0]["Identifier"]
    new_blk_id: str = steps[1]["Identifier"]
    join_step: SingleJson = steps[2]
    assert join_step["ParentStepIdentifier"] == f"{new_cond_id};{new_blk_id}"
    assert join_step["ParentStepIdentifiers"] == [new_cond_id, new_blk_id]
    assert json.loads(str(join_step["PreviousResultCondition"])) == {new_cond_id: "1"}
    assert doc["WidgetTemplates"][0]["StepIdentifier"] == new_cond_id
    assert doc["WidgetTemplates"][0]["BlockStepIdentifier"] == new_blk_id
    ov: SingleJson = doc["OverviewTemplatesDetails"][0]["OverviewTemplate"]
    assert ov["PlaybookDefinitionIdentifier"] == "new-pb"
    assert ov["Widgets"][0]["StepIdentifier"] == new_cond_id
    assert doc["Definition"]["OverviewTemplates"][0]["PlaybookDefinitionIdentifier"] == "new-pb"


def test_duplicate_playbook_cli_passes_replace_and_options(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[duplicate_ops.PlaybookDuplicateOptions] = []

    def fake_execute(options: duplicate_ops.PlaybookDuplicateOptions) -> None:
        captured.append(options)

    monkeypatch.setattr("mp.dev_env.sub_commands.playbook.duplicate._execute_duplicate_playbook", fake_execute)
    result = runner.invoke(
        dev_env_app,
        [
            "duplicate",
            "playbook",
            "Dev Flow",
            "--target-folder",
            "Staging",
            "--new-name",
            "Staging Flow",
            "--duplicate-blocks",
            "--block-prefix",
            "STG",
            "--enable",
            "--replace",
        ],
    )
    assert result.exit_code == 0
    assert len(captured) == 1
    assert captured[0] == duplicate_ops.PlaybookDuplicateOptions(
        playbook="Dev Flow",
        new_name="Staging Flow",
        target_folder="Staging",
        duplicate_blocks=True,
        block_prefix="STG",
        enable=True,
        replace=True,
    )
