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

from mp.dev_env.sub_commands.playbook import push as pb_push
from mp.dev_env.sub_commands.playbook import push_ops, workflow_ops

if TYPE_CHECKING:
    from pathlib import Path

    from mp.core.custom_types import SingleJson


def _make_built_playbook_doc(
    *,
    wf_id: str,
    name: str,
    is_block: bool = False,
    nested_block_id: str | None = None,
    block_step_name: str = "Enrichment Hosts",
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
                "InstanceName": block_step_name,
                "Name": block_step_name,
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


def test_stage_built_playbooks_remaps_existing_server_block_and_parallel_steps(tmp_path: Path) -> None:
    pb_file: Path = tmp_path / "pb.json"
    doc: SingleJson = _make_built_playbook_doc(
        wf_id="pb-local-id",
        name="Case Alert Workflow 2",
        nested_block_id="dev-block-uuid",
    )
    doc["Definition"]["Steps"].append(
        {
            "Identifier": "parallel-container",
            "Type": 0,
            "ParallelActions": [
                {
                    "Identifier": "nested-in-parallel",
                    "Name": "Enrichment Hosts",
                    "Type": 5,
                    "Parameters": [
                        {"Name": "NestedWorkflowIdentifier", "Value": "stale-parallel-id", "DefaultValue": ""}
                    ],
                }
            ],
        }
    )
    pb_file.write_text(json.dumps(doc), encoding="utf-8")

    staging_dir: Path = tmp_path / "staged"
    staging_dir.mkdir()
    installed_cards: list[SingleJson] = [
        {"name": "Enrichment Hosts", "identifier": "server-block-uuid-999", "playbookType": "NESTED"}
    ]
    staged = push_ops.stage_built_playbooks_for_zip(
        [pb_file],
        staging_dir,
        push_ops.PlaybookStagingConfig(
            installed_cards=installed_cards,
            local_block_names_by_id={"dev-block-uuid": "Enrichment Hosts"},
        ),
    )
    loaded: SingleJson = json.loads(staged[0].read_text(encoding="utf-8"))
    assert loaded["Definition"]["Steps"][0]["Parameters"][0]["Value"] == "server-block-uuid-999"
    assert loaded["Definition"]["Steps"][0]["Parameters"][0]["DefaultValue"] == "server-block-uuid-999"
    parallel_param = loaded["Definition"]["Steps"][1]["ParallelActions"][0]["Parameters"][0]
    assert parallel_param["Value"] == "server-block-uuid-999"


def test_push_playbook_without_options_uses_direct_upload(tmp_path: Path) -> None:
    zip_path: Path = tmp_path / "flow.zip"
    zip_path.write_bytes(b"PK")
    api: mock.MagicMock = mock.MagicMock()
    api.upload_playbook.return_value = {"ok": True}

    res = push_ops.push_playbook_with_options(api, zip_path, push_ops.PlaybookPushOptions())
    assert res == {"ok": True}
    api.upload_playbook.assert_called_once_with(zip_path)
    api.list_playbooks.assert_not_called()


def test_push_playbook_replace_folder_enable_and_nested_block_chain(tmp_path: Path) -> None:
    zip_path: Path = tmp_path / "case_alert_workflow.zip"
    zip_path.write_bytes(b"PK\x03\x04dummy")

    before_cards: list[SingleJson] = [
        {"name": "Case Alert Workflow", "identifier": "orig-pb", "categoryName": "Default", "playbookType": 0},
        {"name": "Parent Block", "identifier": "orig-blk-parent", "categoryName": "Default", "playbookType": 1},
        {"name": "Child Block", "identifier": "orig-blk-child", "categoryName": "Default", "playbookType": 1},
    ]
    after_cards: list[SingleJson] = [
        *before_cards,
        {"name": "IMPORT 1 - Case Alert Workflow", "identifier": "tmp-pb", "playbookType": 0},
        {"name": "IMPORT 1 - Parent Block", "identifier": "tmp-blk-parent", "playbookType": 1},
        {"name": "IMPORT 1 - Child Block", "identifier": "tmp-blk-child", "playbookType": 1},
    ]
    full_infos: dict[str, SingleJson] = {
        "orig-blk-child": {"id": 9, "identifier": "orig-blk-child", "name": "Child Block", "isEnabled": True},
        "tmp-blk-child": {"id": 19, "identifier": "tmp-blk-child", "name": "IMPORT 1 - Child Block", "steps": []},
        "orig-blk-parent": {"id": 10, "identifier": "orig-blk-parent", "name": "Parent Block", "isEnabled": True},
        "tmp-blk-parent": {
            "id": 20,
            "identifier": "tmp-blk-parent",
            "name": "IMPORT 1 - Parent Block",
            "steps": [
                {
                    "id": 88,
                    "identifier": "st-sub",
                    "parameters": [
                        {"name": "NestedWorkflowIdentifier", "value": "tmp-blk-child", "defaultValue": "tmp-blk-child"}
                    ],
                }
            ],
        },
        "orig-pb": {
            "id": 11,
            "identifier": "orig-pb",
            "name": "Case Alert Workflow",
            "categoryId": 1,
            "categoryName": "Default",
            "isEnabled": False,
        },
        "tmp-pb": {
            "id": 21,
            "identifier": "tmp-pb",
            "name": "IMPORT 1 - Case Alert Workflow",
            "steps": [
                {
                    "id": 101,
                    "identifier": "step-b",
                    "parameters": [
                        {
                            "name": "NestedWorkflowIdentifier",
                            "value": "tmp-blk-parent",
                            "defaultValue": "tmp-blk-parent",
                        }
                    ],
                }
            ],
            "trigger": {"id": 55, "type": 18},
        },
    }

    api: mock.MagicMock = mock.MagicMock()
    api.list_playbook_categories.return_value = []
    api.create_playbook_category.return_value = {"id": 7, "name": "Staging Playbooks"}
    api.upload_playbook.return_value = ["IMPORT 1 - Case Alert Workflow"]
    api.list_playbooks.return_value = after_cards
    api.get_playbook_full_info.side_effect = lambda wf_id: full_infos[wf_id]

    saved_defs: list[SingleJson] = []
    api.save_playbook_definition.side_effect = lambda d: saved_defs.append(d) or d

    opts = push_ops.PlaybookPushOptions(replace=True, folder="Staging Playbooks", enable=True)
    push_ops.push_playbook_with_options(api, zip_path, opts, pre_cards=before_cards)

    assert len(saved_defs) == 3
    by_id = {d["identifier"]: d for d in saved_defs}
    # Nested block-in-block reference updated to preserved child UUID
    assert by_id["orig-blk-parent"]["steps"][0]["parameters"][0]["value"] == "orig-blk-child"
    # Main playbook updated in place, moved, enabled, and linked to preserved parent block
    assert by_id["orig-pb"]["isEnabled"] is True
    assert by_id["orig-pb"]["categoryId"] == 7
    assert by_id["orig-pb"]["categoryName"] == "Staging Playbooks"
    assert by_id["orig-pb"]["steps"][0]["parameters"][0]["value"] == "orig-blk-parent"
    assert by_id["orig-pb"]["steps"][0]["workflowIdentifier"] == "orig-pb"
    assert by_id["orig-pb"]["trigger"]["id"] == 0
    # Temporary playbooks must be deleted before temporary blocks to avoid ATTACHED failures.
    assert api.delete_playbooks.call_args_list == [
        mock.call(["tmp-pb"]),
        mock.call(["tmp-blk-parent", "tmp-blk-child"]),
    ]


def test_push_playbook_replace_cleans_up_temp_blocks_even_when_playbook_save_fails(tmp_path: Path) -> None:
    zip_path: Path = tmp_path / "fail_case.zip"
    zip_path.write_bytes(b"PK")

    before_cards: list[SingleJson] = [
        {"name": "Flow", "identifier": "orig-pb", "playbookType": 0},
        {"name": "Shared Blk", "identifier": "orig-blk", "playbookType": 1},
    ]
    after_cards: list[SingleJson] = [
        *before_cards,
        {"name": "IMPORT 1 - Flow", "identifier": "tmp-pb", "playbookType": 0},
        {"name": "IMPORT 1 - Shared Blk", "identifier": "tmp-blk", "playbookType": 1},
    ]
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.return_value = after_cards
    api.get_playbook_full_info.side_effect = lambda wf_id: {"id": "10", "identifier": wf_id, "name": wf_id, "steps": []}
    api.save_playbook_definition.side_effect = [{}, RuntimeError("Backend save error")]

    opts = push_ops.PlaybookPushOptions(replace=True)
    with pytest.raises(RuntimeError, match="Backend save error"):
        push_ops.push_playbook_with_options(api, zip_path, opts, pre_cards=before_cards)

    # Both temporary playbook and temporary block must be cleaned up in order (playbooks before blocks)
    assert api.delete_playbooks.call_args_list == [mock.call(["tmp-pb"]), mock.call(["tmp-blk"])]


def test_merge_workflow_full_info_handles_string_and_bool_ids_safely() -> None:
    old_full_str: SingleJson = {
        "id": "42",
        "identifier": "orig-uuid",
        "name": "Original Flow",
        "isEnabled": True,
        "categoryId": 3,
        "categoryName": "Dev",
    }
    new_full: SingleJson = {
        "id": "99",
        "identifier": "temp-uuid",
        "name": "IMPORT 1 - Original Flow",
        "isEnabled": False,
        "steps": [{"id": "100", "parallelActions": [{"id": "101"}]}],
        "trigger": {"id": "50"},
    }
    merged = workflow_ops.merge_workflow_full_info(old_full_str, new_full)
    assert merged["id"] == "42"
    assert merged["isEnabled"] is True
    assert merged["categoryName"] == "Dev"
    assert merged["steps"][0]["id"] == "0"
    assert merged["steps"][0]["parallelActions"][0]["id"] == "0"
    assert merged["trigger"]["id"] == "0"

    # Guard bool id: bool is subclass of int, must not use integer zero_id
    old_full_bool: SingleJson = {"id": True, "identifier": "orig-uuid", "name": "Original Flow"}
    merged_bool = workflow_ops.merge_workflow_full_info(old_full_bool, new_full)
    assert merged_bool["steps"][0]["id"] == "0"


def test_push_playbook_cli_preserves_typer_exit_on_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(pb_push.utils, "get_playbook_path_by_name", lambda _p, src=None: tmp_path)
    monkeypatch.setattr("mp.core.utils.get_playbook_dependent_blocks_ids", lambda _p: set())
    monkeypatch.setattr(pb_push.utils, "build_playbook", lambda _c, src=None: None)
    monkeypatch.setattr(pb_push, "_package_and_upload_playbook", mock.MagicMock(side_effect=typer.Exit(2)))
    with pytest.raises(typer.Exit) as exc_info:
        pb_push.push_playbook("my_pb")
    assert exc_info.value.exit_code == 2


def test_collect_local_block_names_by_id_scans_default_repos_when_src_none(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    block_dir: Path = tmp_path / "commercial" / "sample_block"
    block_dir.mkdir(parents=True)
    (block_dir / "definition.yaml").write_text("identifier: blk-id-1\n", encoding="utf-8")

    fake_meta = mock.MagicMock()
    fake_meta.type_ = push_ops.PlaybookType.BLOCK
    fake_meta.identifier = "blk-id-1"
    fake_meta.name = "Sample Block"

    monkeypatch.setattr(push_ops.mp.core.file_utils, "create_or_get_playbooks_root_dir", lambda: tmp_path)
    monkeypatch.setattr(
        push_ops.mp.core.constants,
        "PLAYBOOKS_DIRS_NAMES_DICT",
        {push_ops.mp.core.constants.COMMERCIAL_REPO_NAME: ["commercial"]},
    )
    monkeypatch.setattr(push_ops.PlaybookMetadata, "from_non_built_path", lambda _p: fake_meta)

    assert push_ops.collect_local_block_names_by_id(src=None) == {"blk-id-1": "Sample Block"}


def test_upload_and_finalize_ignores_concurrently_created_workflows(tmp_path: Path) -> None:
    zip_path: Path = tmp_path / "my_flow.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("My Flow.json", json.dumps({"Definition": {"Identifier": "local-id", "Name": "My Flow"}}))

    before_cards: list[SingleJson] = [
        {"name": "My Flow", "identifier": "orig-my-flow", "playbookType": 0},
        {"name": "Other Customer PB", "identifier": "orig-other", "playbookType": 0},
    ]
    after_cards: list[SingleJson] = [
        *before_cards,
        {"name": "IMPORT 1 - My Flow", "identifier": "tmp-my-flow", "playbookType": 0},
        {"name": "Concurrent Brand New PB", "identifier": "concurrent-new", "playbookType": 0},
        {"name": "IMPORT 1 - Other Customer PB", "identifier": "concurrent-dup", "playbookType": 0},
    ]
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.return_value = after_cards
    api.get_playbook_full_info.side_effect = lambda wf_id: {"id": "1", "identifier": wf_id, "name": wf_id, "steps": []}
    api.save_playbook_definition.side_effect = lambda d: d

    opts = push_ops.PlaybookPushOptions(replace=True, folder="Target", enable=True)
    _, effective_ids, replaced = push_ops.upload_and_finalize_archive(
        api, zip_path, before_cards=before_cards, options=opts, target_category=(5, "Target")
    )

    assert replaced is True
    assert effective_ids == ["orig-my-flow"]
    api.move_playbooks_to_category.assert_called_once_with(5, ["orig-my-flow"])
    api.delete_playbooks.assert_called_once_with(["tmp-my-flow"])


def test_upload_and_finalize_cleanup_error_does_not_mask_original_error(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    zip_path: Path = tmp_path / "my_flow.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("Shared Blk.json", json.dumps({"Definition": {"Identifier": "local-blk", "Name": "Shared Blk"}}))
        zf.writestr("My Flow.json", json.dumps({"Definition": {"Identifier": "local-pb", "Name": "My Flow"}}))

    before_cards: list[SingleJson] = [
        {"name": "Shared Blk", "identifier": "orig-blk", "playbookType": 1},
        {"name": "My Flow", "identifier": "orig-pb", "playbookType": 0},
    ]
    after_cards: list[SingleJson] = [
        *before_cards,
        {"name": "IMPORT 1 - Shared Blk", "identifier": "tmp-blk", "playbookType": 1},
        {"name": "IMPORT 1 - My Flow", "identifier": "tmp-pb", "playbookType": 0},
    ]
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.return_value = after_cards
    api.get_playbook_full_info.side_effect = lambda wf_id: {"id": "1", "identifier": wf_id, "name": wf_id, "steps": []}

    def _save(wf: SingleJson) -> SingleJson:
        if wf["identifier"] == "orig-pb":
            msg = "save boom"
            raise RuntimeError(msg)
        return wf

    api.save_playbook_definition.side_effect = _save
    api.delete_playbooks.side_effect = RuntimeError("cleanup boom")

    opts = push_ops.PlaybookPushOptions(replace=True)
    with caplog.at_level("WARNING"), pytest.raises(RuntimeError, match="save boom"):
        push_ops.upload_and_finalize_archive(
            api, zip_path, before_cards=before_cards, options=opts, target_category=None
        )

    assert api.delete_playbooks.call_args_list == [mock.call(["tmp-pb"]), mock.call(["tmp-blk"])]
    assert "tmp-pb" in caplog.text
    assert "tmp-blk" in caplog.text


def _write_test_zip(zip_path: Path, entries: dict[str, SingleJson]) -> Path:
    with zipfile.ZipFile(zip_path, "w") as zf:
        for filename, definition in entries.items():
            zf.writestr(filename, json.dumps({"Definition": definition}))
    return zip_path


def _make_full_info_nested_step(
    *,
    step_id: str,
    workflow_id: str,
    nested_block_id: str,
    row_id: int | str = 1,
) -> SingleJson:
    return {
        "id": row_id,
        "identifier": step_id,
        "originalStepIdentifier": step_id,
        "workflowIdentifier": workflow_id,
        "parameters": [
            {"name": "NestedWorkflowIdentifier", "value": nested_block_id, "defaultValue": nested_block_id}
        ],
    }


def test_stage_built_playbooks_rekey_blocks_preserves_enable_and_rewrites_refs(tmp_path: Path) -> None:
    blk_doc: SingleJson = _make_built_playbook_doc(wf_id="archived-blk-uuid", name="Shared Blk", is_block=True)
    blk_doc["Definition"]["IsEnable"] = True
    pb_doc: SingleJson = _make_built_playbook_doc(
        wf_id="pb-local-uuid",
        name="Alert Flow",
        nested_block_id="archived-blk-uuid",
        block_step_name="Shared Blk",
    )
    blk_file: Path = tmp_path / "shared_blk.json"
    pb_file: Path = tmp_path / "alert_flow.json"
    blk_file.write_text(json.dumps(blk_doc), encoding="utf-8")
    pb_file.write_text(json.dumps(pb_doc), encoding="utf-8")

    staging_dir: Path = tmp_path / "staged"
    staging_dir.mkdir()
    staged: list[Path] = push_ops.stage_built_playbooks_for_zip(
        [pb_file, blk_file],
        staging_dir,
        push_ops.PlaybookStagingConfig(
            installed_cards=[],
            local_block_names_by_id={},
            rekey_blocks=True,
        ),
    )
    loaded_by_name: dict[str, SingleJson] = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in staged}
    new_blk_id: str = loaded_by_name["shared_blk.json"]["Definition"]["Identifier"]
    assert new_blk_id != "archived-blk-uuid"
    assert loaded_by_name["shared_blk.json"]["Definition"]["OriginalWorkflowIdentifier"] == new_blk_id
    assert loaded_by_name["shared_blk.json"]["Definition"]["IsEnable"] is True
    step_param: SingleJson = loaded_by_name["alert_flow.json"]["Definition"]["Steps"][0]["Parameters"][0]
    assert step_param["Value"] == new_blk_id
    assert step_param["DefaultValue"] == new_blk_id


def test_upload_and_finalize_handles_copy_of_blocks_and_active_instance_versioned_ids(tmp_path: Path) -> None:
    zip_path: Path = _write_test_zip(
        tmp_path / "alert_wiz.zip",
        {
            "det_overwrite.json": {"Identifier": "git-blk", "Name": "det_overwrite", "PlaybookType": 1},
            "alert_wiz.json": {"Identifier": "git-pb", "Name": "alert_wiz", "PlaybookType": 0},
        },
    )

    before_cards: list[SingleJson] = [
        {"name": "det_overwrite", "identifier": "blk-v1", "playbookType": "NESTED"},
        {"name": "alert_wiz", "identifier": "pb-v1", "playbookType": "REGULAR"},
    ]
    after_cards: list[SingleJson] = [
        *before_cards,
        {"name": "Copy of det_overwrite - 2", "identifier": "tmp-copy-blk", "playbookType": "NESTED"},
        {"name": "IMPORT 1 - alert_wiz", "identifier": "tmp-pb", "playbookType": "REGULAR"},
    ]
    full_infos: dict[str, SingleJson] = {
        "blk-v1": {
            "id": "10",
            "identifier": "blk-v1",
            "originalPlaybookIdentifier": "blk-orig",
            "name": "det_overwrite",
        },
        "tmp-copy-blk": {"id": "20", "identifier": "tmp-copy-blk", "name": "Copy of det_overwrite - 2", "steps": []},
        "pb-v1": {"id": "11", "identifier": "pb-v1", "originalPlaybookIdentifier": "pb-orig", "name": "alert_wiz"},
        "tmp-pb": {
            "id": "21",
            "identifier": "tmp-pb",
            "name": "IMPORT 1 - alert_wiz",
            "steps": [
                _make_full_info_nested_step(
                    step_id="tmp-step-1", workflow_id="tmp-pb", nested_block_id="tmp-copy-blk", row_id="301"
                )
            ],
            "stepsRelations": [{"fromStep": "tmp-step-1", "toStep": "tmp-step-1"}],
            "trigger": {"id": "401", "identifier": "tmp-trig-1"},
        },
    }

    saved_payloads: list[SingleJson] = []

    def _save_with_versioning(wf: SingleJson) -> SingleJson:
        saved_payloads.append(wf)
        if wf["identifier"] == "blk-v1":
            return {**wf, "identifier": "blk-v2"}
        if wf["identifier"] == "pb-v1":
            return {**wf, "identifier": "pb-v2"}
        return wf

    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.return_value = after_cards
    api.get_playbook_full_info.side_effect = lambda wf_id: full_infos[wf_id]
    api.save_playbook_definition.side_effect = _save_with_versioning

    opts = push_ops.PlaybookPushOptions(replace=True, folder="Prod", enable=True)
    _, effective_ids, replaced = push_ops.upload_and_finalize_archive(
        api, zip_path, before_cards=before_cards, options=opts, target_category=(9, "Prod")
    )

    assert replaced is True
    assert effective_ids == ["pb-v2"]
    api.move_playbooks_to_category.assert_called_once_with(9, ["pb-v2"])
    # Playbook step must point to the newly versioned active block UUID (blk-v2), not archived blk-v1
    pb_saved = saved_payloads[1]
    assert pb_saved["steps"][0]["workflowIdentifier"] == "pb-v1"
    assert pb_saved["steps"][0]["identifier"] != "tmp-step-1"
    assert pb_saved["steps"][0]["parameters"][0]["value"] == "blk-v2"
    assert pb_saved["stepsRelations"][0]["fromStep"] == pb_saved["steps"][0]["identifier"]
    assert pb_saved["trigger"]["identifier"] != "tmp-trig-1"
    assert api.delete_playbooks.call_args_list == [mock.call(["tmp-pb"]), mock.call(["tmp-copy-blk"])]


def test_merge_workflow_full_info_rekeys_steps_relations_loops_and_widgets() -> None:
    old_full: SingleJson = {
        "id": "10",
        "identifier": "target-wf",
        "originalPlaybookIdentifier": "orig-wf",
        "name": "Target PB",
        "isEnabled": True,
    }
    new_full: SingleJson = {
        "id": "99",
        "identifier": "temp-wf",
        "name": "IMPORT 1 - Target PB",
        "steps": [
            {
                "id": "1",
                "identifier": "s-start",
                "originalStepIdentifier": "s-start",
                "workflowIdentifier": "temp-wf",
                "endLoopStepIdentifier": "s-end",
                "parameters": [{"name": "EndLoopStepIdentifier", "value": "s-end", "defaultValue": "s-end"}],
            },
            {
                "id": "2",
                "identifier": "s-end",
                "originalStepIdentifier": "s-end",
                "workflowIdentifier": "temp-wf",
                "parentStepIdentifier": "s-start;s-par",
                "parentStepIdentifiers": ["s-start"],
                "startLoopStepIdentifier": "s-start",
                "parentStepContainerId": "s-start",
                "previousResultCondition": json.dumps({"s-start": "Success"}),
                "parameters": [{"name": "StartLoopStepIdentifier", "value": "s-start", "defaultValue": "s-start"}],
                "parallelActions": [
                    {
                        "id": "3",
                        "identifier": "s-par",
                        "originalStepIdentifier": "s-par",
                        "workflowIdentifier": "temp-wf",
                        "previousResultCondition": {"s-start": "Failed"},
                    }
                ],
            },
        ],
        "stepsRelations": [
            {"fromStep": "t-old", "toStep": "s-start"},
            {"fromStep": "s-start", "toStep": "s-end"},
        ],
        "trigger": {
            "id": "7",
            "identifier": "t-old",
            "definitionIdentifier": "temp-wf",
            "workflowName": "IMPORT 1 - Target PB",
        },
        "overviewTemplates": [
            {
                "id": "8",
                "identifier": "ov-old",
                "playbookIdentifier": "temp-wf",
                "widgets": [
                    {
                        "metadata": {
                            "id": "9",
                            "identifier": "w-old",
                            "templateIdentifier": "ov-old",
                            "stepIdentifier": "s-start",
                            "blockStepIdentifier": "s-par",
                        }
                    }
                ],
            }
        ],
    }

    merged = workflow_ops.merge_workflow_full_info(old_full, new_full)
    s0, s1 = merged["steps"]
    sp = s1["parallelActions"][0]
    assert s0["workflowIdentifier"] == "target-wf"
    assert s1["workflowIdentifier"] == "target-wf"
    assert sp["workflowIdentifier"] == "target-wf"
    assert s0["identifier"] != "s-start"
    assert s1["identifier"] != "s-end"
    assert sp["identifier"] != "s-par"
    assert s0["endLoopStepIdentifier"] == s1["identifier"]
    assert s0["parameters"][0]["value"] == s1["identifier"]
    assert s1["parentStepIdentifier"] == f"{s0['identifier']};{sp['identifier']}"
    assert s1["parentStepIdentifiers"] == [s0["identifier"]]
    assert s1["startLoopStepIdentifier"] == s0["identifier"]
    assert s1["parentStepContainerId"] == s0["identifier"]
    assert json.loads(s1["previousResultCondition"]) == {s0["identifier"]: "Success"}
    assert sp["previousResultCondition"] == {s0["identifier"]: "Failed"}
    assert s1["parameters"][0]["value"] == s0["identifier"]
    assert s1["parameters"][0]["defaultValue"] == s0["identifier"]
    assert merged["trigger"]["identifier"] != "t-old"
    assert merged["trigger"]["definitionIdentifier"] == "target-wf"
    assert merged["trigger"]["workflowName"] == "Target PB"
    assert merged["stepsRelations"] == [
        {"fromStep": merged["trigger"]["identifier"], "toStep": s0["identifier"]},
        {"fromStep": s0["identifier"], "toStep": s1["identifier"]},
    ]
    w_meta = merged["overviewTemplates"][0]["widgets"][0]["metadata"]
    assert w_meta["stepIdentifier"] == s0["identifier"]
    assert w_meta["blockStepIdentifier"] == sp["identifier"]


def test_replace_refreshes_parent_card_when_block_save_auto_clones_parent(tmp_path: Path) -> None:
    zip_path: Path = _write_test_zip(
        tmp_path / "pkg.zip",
        {
            "pb.json": {"Name": "Prod PB", "PlaybookType": 0},
            "blk.json": {"Name": "Prod Block", "PlaybookType": 1},
        },
    )
    before_cards: list[SingleJson] = [
        {"identifier": "pb-v1", "name": "Prod PB", "playbookType": 0, "isEnabled": True},
        {"identifier": "blk-v1", "name": "Prod Block", "playbookType": 1, "isEnabled": True},
    ]
    after_upload_cards: list[SingleJson] = [
        *before_cards,
        {"identifier": "tmp-pb", "name": "IMPORT 1 - Prod PB", "playbookType": 0},
        {"identifier": "tmp-blk", "name": "IMPORT 1 - Prod Block", "playbookType": 1},
    ]
    # Saving blk-v1 -> blk-v2 auto-clones referencing parent pb-v1 -> pb-v2 on SOAR
    after_block_save_cards: list[SingleJson] = [
        {"identifier": "pb-v2", "name": "Prod PB", "playbookType": 0, "isEnabled": True},
        {"identifier": "blk-v2", "name": "Prod Block", "playbookType": 1, "isEnabled": True},
        {"identifier": "tmp-pb", "name": "IMPORT 1 - Prod PB", "playbookType": 0},
        {"identifier": "tmp-blk", "name": "IMPORT 1 - Prod Block", "playbookType": 1},
    ]
    full_infos: dict[str, SingleJson] = {
        "blk-v1": {"id": 10, "identifier": "blk-v1", "name": "Prod Block", "isEnabled": True},
        "tmp-blk": {"id": 20, "identifier": "tmp-blk", "name": "IMPORT 1 - Prod Block", "steps": []},
        "pb-v2": {"id": 31, "identifier": "pb-v2", "name": "Prod PB", "isEnabled": True},
        "tmp-pb": {
            "id": 40,
            "identifier": "tmp-pb",
            "name": "IMPORT 1 - Prod PB",
            "steps": [
                _make_full_info_nested_step(step_id="s-1", workflow_id="tmp-pb", nested_block_id="tmp-blk", row_id=41)
            ],
        },
    }

    def _save_wf(wf: SingleJson) -> SingleJson:
        if wf["identifier"] == "blk-v1":
            return {**wf, "identifier": "blk-v2"}
        if wf["identifier"] == "pb-v2":
            return {**wf, "identifier": "pb-v3"}
        return wf

    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.side_effect = [after_upload_cards, after_block_save_cards]
    api.get_playbook_full_info.side_effect = lambda wf_id: full_infos[wf_id]
    api.save_playbook_definition.side_effect = _save_wf

    opts = push_ops.PlaybookPushOptions(replace=True, folder="Prod", enable=True)
    _, effective_ids, replaced = push_ops.upload_and_finalize_archive(
        api, zip_path, before_cards=before_cards, options=opts, target_category=(5, "Prod")
    )

    assert replaced is True
    assert effective_ids == ["pb-v3"]
    api.move_playbooks_to_category.assert_called_once_with(5, ["pb-v3"])
    fetched_ids = [call.args[0] for call in api.get_playbook_full_info.call_args_list]
    assert "pb-v1" not in fetched_ids
    assert "pb-v2" in fetched_ids


def test_replace_orders_nested_blocks_child_first_and_refreshes_block_remap(tmp_path: Path) -> None:
    zip_path: Path = _write_test_zip(
        tmp_path / "nested_blocks.zip",
        {
            "pb.json": {"Name": "Prod PB", "PlaybookType": 0},
            "outer.json": {"Name": "Outer Block", "PlaybookType": 1},
            "inner.json": {"Name": "Inner Block", "PlaybookType": 1},
        },
    )

    before_cards: list[SingleJson] = [
        {"identifier": "pb-v1", "name": "Prod PB", "playbookType": 0, "isEnabled": True},
        {"identifier": "outer-v1", "name": "Outer Block", "playbookType": 1, "isEnabled": True},
        {"identifier": "inner-v1", "name": "Inner Block", "playbookType": 1, "isEnabled": True},
    ]
    # Note: list_playbooks returns Outer Block BEFORE Inner Block
    after_upload_cards: list[SingleJson] = [
        *before_cards,
        {"identifier": "tmp-outer", "name": "IMPORT 1 - Outer Block", "playbookType": 1},
        {"identifier": "tmp-inner", "name": "IMPORT 1 - Inner Block", "playbookType": 1},
        {"identifier": "tmp-pb", "name": "IMPORT 1 - Prod PB", "playbookType": 0},
    ]
    # Saving Inner Block (inner-v1 -> inner-v2) auto-clones Outer Block (outer-v1 -> outer-v2)
    after_inner_save_cards: list[SingleJson] = [
        {"identifier": "pb-v1", "name": "Prod PB", "playbookType": 0, "isEnabled": True},
        {"identifier": "outer-v2", "name": "Outer Block", "playbookType": 1, "isEnabled": True},
        {"identifier": "inner-v2", "name": "Inner Block", "playbookType": 1, "isEnabled": True},
        {"identifier": "tmp-outer", "name": "IMPORT 1 - Outer Block", "playbookType": 1},
        {"identifier": "tmp-inner", "name": "IMPORT 1 - Inner Block", "playbookType": 1},
        {"identifier": "tmp-pb", "name": "IMPORT 1 - Prod PB", "playbookType": 0},
    ]
    # Saving Outer Block (outer-v2 -> outer-v3) auto-clones Prod PB (pb-v1 -> pb-v2);
    # simulate a subsequent auto-clone of Outer Block to outer-v4 to verify block_remap refresh too.
    after_all_blocks_saved_cards: list[SingleJson] = [
        {"identifier": "pb-v2", "name": "Prod PB", "playbookType": 0, "isEnabled": True},
        {"identifier": "outer-v4", "name": "Outer Block", "playbookType": 1, "isEnabled": True},
        {"identifier": "inner-v2", "name": "Inner Block", "playbookType": 1, "isEnabled": True},
        {"identifier": "tmp-outer", "name": "IMPORT 1 - Outer Block", "playbookType": 1},
        {"identifier": "tmp-inner", "name": "IMPORT 1 - Inner Block", "playbookType": 1},
        {"identifier": "tmp-pb", "name": "IMPORT 1 - Prod PB", "playbookType": 0},
    ]
    full_infos: dict[str, SingleJson] = {
        "inner-v1": {"id": 1, "identifier": "inner-v1", "name": "Inner Block", "isEnabled": True},
        "tmp-inner": {"id": 2, "identifier": "tmp-inner", "name": "IMPORT 1 - Inner Block", "steps": []},
        "outer-v2": {"id": 3, "identifier": "outer-v2", "name": "Outer Block", "isEnabled": True},
        "tmp-outer": {
            "id": 4,
            "identifier": "tmp-outer",
            "name": "IMPORT 1 - Outer Block",
            "steps": [
                _make_full_info_nested_step(
                    step_id="s-outer", workflow_id="tmp-outer", nested_block_id="tmp-inner", row_id=41
                )
            ],
        },
        "pb-v2": {"id": 5, "identifier": "pb-v2", "name": "Prod PB", "isEnabled": True},
        "tmp-pb": {
            "id": 6,
            "identifier": "tmp-pb",
            "name": "IMPORT 1 - Prod PB",
            "steps": [
                _make_full_info_nested_step(
                    step_id="s-pb", workflow_id="tmp-pb", nested_block_id="tmp-outer", row_id=61
                )
            ],
        },
    }
    saved_order: list[str] = []
    saved_payloads: dict[str, SingleJson] = {}

    def _save_wf(wf: SingleJson) -> SingleJson:
        saved_order.append(str(wf["identifier"]))
        saved_payloads[str(wf["identifier"])] = wf
        if wf["identifier"] == "inner-v1":
            return {**wf, "identifier": "inner-v2"}
        if wf["identifier"] == "outer-v2":
            return {**wf, "identifier": "outer-v3"}
        if wf["identifier"] == "pb-v2":
            return {**wf, "identifier": "pb-v3"}
        return wf

    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.side_effect = [after_upload_cards, after_inner_save_cards, after_all_blocks_saved_cards]
    api.get_playbook_full_info.side_effect = lambda wf_id: full_infos[wf_id]
    api.save_playbook_definition.side_effect = _save_wf

    opts = push_ops.PlaybookPushOptions(replace=True, folder="Prod", enable=True)
    _, effective_ids, replaced = push_ops.upload_and_finalize_archive(
        api, zip_path, before_cards=before_cards, options=opts, target_category=(5, "Prod")
    )

    assert replaced is True
    assert effective_ids == ["pb-v3"]
    assert saved_order == ["inner-v1", "outer-v2", "pb-v2"]
    assert saved_payloads["outer-v2"]["steps"][0]["parameters"][0]["value"] == "inner-v2"
    assert saved_payloads["pb-v2"]["steps"][0]["parameters"][0]["value"] == "outer-v4"
    assert api.delete_playbooks.call_args_list == [mock.call(["tmp-pb"]), mock.call(["tmp-outer", "tmp-inner"])]


def test_replace_remaps_brand_new_outer_block_calling_existing_shared_block(tmp_path: Path) -> None:
    zip_path: Path = _write_test_zip(
        tmp_path / "new_outer_existing_inner.zip",
        {
            "pb.json": {"Name": "Prod PB", "PlaybookType": 0},
            "new_outer.json": {"Name": "BrandNewOuterBlock", "PlaybookType": 1},
            "shared.json": {"Name": "ExistingSharedBlock", "PlaybookType": 1},
        },
    )
    before_cards: list[SingleJson] = [
        {"identifier": "pb-v1", "name": "Prod PB", "playbookType": 0, "isEnabled": True},
        {"identifier": "orig-shared-v1", "name": "ExistingSharedBlock", "playbookType": 1, "isEnabled": True},
    ]
    after_upload_cards: list[SingleJson] = [
        *before_cards,
        {"identifier": "new-outer-id", "name": "BrandNewOuterBlock", "playbookType": 1},
        {"identifier": "tmp-shared", "name": "IMPORT 1 - ExistingSharedBlock", "playbookType": 1},
        {"identifier": "tmp-pb", "name": "IMPORT 1 - Prod PB", "playbookType": 0},
    ]
    after_shared_save_cards: list[SingleJson] = [
        {"identifier": "pb-v1", "name": "Prod PB", "playbookType": 0, "isEnabled": True},
        {"identifier": "orig-shared-v2", "name": "ExistingSharedBlock", "playbookType": 1, "isEnabled": True},
        {"identifier": "new-outer-id", "name": "BrandNewOuterBlock", "playbookType": 1},
        {"identifier": "tmp-shared", "name": "IMPORT 1 - ExistingSharedBlock", "playbookType": 1},
        {"identifier": "tmp-pb", "name": "IMPORT 1 - Prod PB", "playbookType": 0},
    ]
    full_infos: dict[str, SingleJson] = {
        "orig-shared-v1": {"id": 1, "identifier": "orig-shared-v1", "name": "ExistingSharedBlock", "isEnabled": True},
        "tmp-shared": {"id": 2, "identifier": "tmp-shared", "name": "IMPORT 1 - ExistingSharedBlock", "steps": []},
        "new-outer-id": {
            "id": 3,
            "identifier": "new-outer-id",
            "name": "BrandNewOuterBlock",
            "steps": [
                _make_full_info_nested_step(
                    step_id="s-new-outer", workflow_id="new-outer-id", nested_block_id="tmp-shared", row_id=31
                )
            ],
        },
        "pb-v1": {"id": 4, "identifier": "pb-v1", "name": "Prod PB", "isEnabled": True},
        "tmp-pb": {
            "id": 5,
            "identifier": "tmp-pb",
            "name": "IMPORT 1 - Prod PB",
            "steps": [
                _make_full_info_nested_step(
                    step_id="s-pb", workflow_id="tmp-pb", nested_block_id="new-outer-id", row_id=51
                )
            ],
        },
    }
    saved_payloads: dict[str, SingleJson] = {}

    def _save_wf(wf: SingleJson) -> SingleJson:
        saved_payloads[str(wf["identifier"])] = wf
        if wf["identifier"] == "orig-shared-v1":
            return {**wf, "identifier": "orig-shared-v2"}
        return wf

    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.side_effect = [after_upload_cards, after_shared_save_cards]
    api.get_playbook_full_info.side_effect = lambda wf_id: full_infos[wf_id]
    api.save_playbook_definition.side_effect = _save_wf

    opts = push_ops.PlaybookPushOptions(replace=True, folder="Prod", enable=True)
    _, effective_ids, replaced = push_ops.upload_and_finalize_archive(
        api, zip_path, before_cards=before_cards, options=opts, target_category=(5, "Prod")
    )

    assert replaced is True
    assert effective_ids == ["pb-v1"]
    assert saved_payloads["new-outer-id"]["steps"][0]["parameters"][0]["value"] == "orig-shared-v2"
    assert saved_payloads["new-outer-id"]["steps"][0]["parameters"][0]["defaultValue"] == "orig-shared-v2"
    assert saved_payloads["pb-v1"]["steps"][0]["parameters"][0]["value"] == "new-outer-id"
    assert api.delete_playbooks.call_args_list == [mock.call(["tmp-pb"]), mock.call(["tmp-shared"])]


def test_replace_cleans_up_staging_playbook_and_block_on_midflight_move_failure(tmp_path: Path) -> None:
    zip_path: Path = _write_test_zip(
        tmp_path / "move_fail.zip",
        {
            "blk.json": {"Name": "Shared Blk", "PlaybookType": 1},
            "pb.json": {"Name": "Flow", "PlaybookType": 0},
        },
    )

    before_cards: list[SingleJson] = [
        {"name": "Shared Blk", "identifier": "orig-blk", "playbookType": 1},
        {"name": "Flow", "identifier": "orig-pb", "playbookType": 0},
    ]
    after_cards: list[SingleJson] = [
        *before_cards,
        {"name": "IMPORT 1 - Shared Blk", "identifier": "tmp-blk", "playbookType": 1},
        {"name": "IMPORT 1 - Flow", "identifier": "tmp-pb", "playbookType": 0},
    ]
    api: mock.MagicMock = mock.MagicMock()
    api.list_playbooks.return_value = after_cards
    api.get_playbook_full_info.side_effect = lambda wf_id: {"id": "1", "identifier": wf_id, "name": wf_id, "steps": []}
    api.save_playbook_definition.side_effect = lambda wf: wf
    api.move_playbooks_to_category.side_effect = RuntimeError("move failed")

    opts = push_ops.PlaybookPushOptions(replace=True, folder="Prod")
    with pytest.raises(RuntimeError, match="move failed"):
        push_ops.upload_and_finalize_archive(
            api, zip_path, before_cards=before_cards, options=opts, target_category=(7, "Prod")
        )

    assert api.delete_playbooks.call_args_list == [mock.call(["tmp-pb"]), mock.call(["tmp-blk"])]
