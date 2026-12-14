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

"""Pure in-memory workflow definition merging, re-keying, and archive cloning helpers."""

from __future__ import annotations

import copy
import dataclasses
import io
import json
import logging
import uuid
import zipfile
from typing import TYPE_CHECKING, Any

from mp.core.data_models.playbooks.step.metadata import StepType
from mp.dev_env.sub_commands.playbook.categories import ensure_unique_name

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson

logger: logging.Logger = logging.getLogger(__name__)

NESTED_WORKFLOW_PARAM: str = "NestedWorkflowIdentifier"


@dataclasses.dataclass(frozen=True, slots=True)
class BlockLinkContext:
    """Context used to remap unresolved local block references to installed SOAR blocks."""

    pushed_ids: set[str]
    installed_ids: set[str]
    installed_blocks_by_name: dict[str, str]
    local_block_names_by_id: dict[str, str]


@dataclasses.dataclass(frozen=True, slots=True)
class CloneArchiveConfig:
    """Configuration for assembling a cloned playbook/block ZIP archive."""

    new_pb_name: str
    duplicate_blocks: bool
    block_prefix: str
    existing_names: set[str]
    replace: bool = False


def remap_missing_built_block_links(steps: list[SingleJson], ctx: BlockLinkContext) -> None:
    """Remap unresolved local nested-block step references to matching installed server blocks.

    Args:
        steps: Built playbook step dictionaries to inspect recursively.
        ctx: Resolution context containing pushed, installed, and local block mappings.

    """
    for step in steps:
        if not isinstance(step, dict):
            continue
        parallel: list[SingleJson] = [p for p in (step.get("ParallelActions") or []) if isinstance(p, dict)]
        if parallel:
            remap_missing_built_block_links(parallel, ctx)
        if step.get("Type") == StepType.BLOCK.value:
            _remap_single_built_block_step(step, ctx)


def merge_workflow_full_info(
    old_full: SingleJson,
    new_full: SingleJson,
    *,
    target_category: tuple[int, str] | None = None,
    force_enable: bool = False,
) -> SingleJson:
    """Merge a newly imported workflow payload onto an existing workflow's server identity.

    Args:
        old_full: Existing workflow full-info dictionary whose identity is preserved.
        new_full: Newly imported workflow full-info dictionary providing updated content.
        target_category: Optional ``(category_id, category_name)`` override.
        force_enable: When True, enable the workflow regardless of its prior state.

    Returns:
        SingleJson: Merged workflow definition ready for ``save_playbook_definition``.

    """
    merged: SingleJson = copy.deepcopy(new_full)
    old_id: Any = old_full.get("id")
    zero_id: int | str = 0 if isinstance(old_id, int) and not isinstance(old_id, bool) else "0"
    target_wf_id: str = str(old_full["identifier"])

    if "id" in old_full:
        merged["id"] = old_id
    merged["identifier"] = target_wf_id
    merged["originalPlaybookIdentifier"] = old_full.get("originalPlaybookIdentifier") or target_wf_id
    merged["name"] = old_full["name"]
    _apply_merged_category(merged, old_full, target_category)
    merged["isEnabled"] = True if force_enable else bool(old_full.get("isEnabled", False))

    for step in merged.get("steps") or []:
        if isinstance(step, dict):
            _reset_full_info_step_db_ids(step, zero_id=zero_id, workflow_id=target_wf_id)

    trigger: Any = merged.get("trigger")
    if isinstance(trigger, dict):
        trigger["id"] = zero_id

    _reset_full_info_overview_templates(merged, zero_id=zero_id, workflow_id=target_wf_id)

    return merged


def remap_full_info_block_steps(steps: list[SingleJson], block_remap: dict[str, str]) -> None:
    """Rewrite nested-block UUID parameters in camelCase full-info steps.

    Args:
        steps: Full-info workflow steps to update recursively.
        block_remap: Mapping of temporary block UUID to target server block UUID.

    """
    for step in steps:
        if not isinstance(step, dict):
            continue
        parallel: list[SingleJson] = [p for p in (step.get("parallelActions") or []) if isinstance(p, dict)]
        if parallel:
            remap_full_info_block_steps(parallel, block_remap)
        _remap_single_full_info_step_params(step, block_remap)


def split_exported_playbook_docs(
    raw_zip: bytes,
    source_pb_id: str,
    source_pb_name: str,
) -> tuple[SingleJson, list[SingleJson]]:
    """Extract and separate the main playbook JSON from nested block JSONs in an export ZIP.

    Args:
        raw_zip: Raw bytes of the exported playbook archive.
        source_pb_id: Source playbook UUID identifier.
        source_pb_name: Source playbook display name.

    Returns:
        tuple[SingleJson, list[SingleJson]]: ``(main_doc, block_docs)``.

    Raises:
        ValueError: If the archive does not contain the source playbook definition.

    """
    main_doc: SingleJson | None = None
    block_docs: list[SingleJson] = []
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zin:
        for info in zin.infolist():
            if not info.filename.endswith(".json"):
                continue
            doc: SingleJson = json.loads(zin.read(info).decode("utf-8"))
            defn: SingleJson = doc.get("Definition") or {}
            is_main: bool = defn.get("Identifier") == source_pb_id or defn.get("Name") == source_pb_name
            if is_main and main_doc is None:
                main_doc = doc
            else:
                block_docs.append(doc)

    if main_doc is None:
        msg: str = f"Exported archive for '{source_pb_name}' did not contain main definition."
        raise ValueError(msg)
    return main_doc, block_docs


def assemble_cloned_archive(
    main_doc: SingleJson,
    block_docs: list[SingleJson],
    config: CloneArchiveConfig,
) -> tuple[bytes, list[str]]:
    """Re-key and package a cloned playbook (and optional cloned blocks) into a ZIP archive.

    Args:
        main_doc: Main playbook built definition document.
        block_docs: Dependent block built definition documents.
        config: Archive cloning options (target name, block prefix, replace mode).

    Returns:
        tuple[bytes, list[str]]: ``(zip_bytes, duplicated_block_names)``.

    """
    block_id_map: dict[str, str] = {}
    duplicated_block_names: list[str] = []
    output_docs: list[tuple[str, SingleJson]] = []

    if config.duplicate_blocks:
        output_docs, block_id_map, duplicated_block_names = _clone_block_documents(block_docs, config)

    new_pb_id: str = str(uuid.uuid4())
    rekey_built_workflow_definition(main_doc, new_id=new_pb_id, new_name=config.new_pb_name)
    if block_id_map:
        rewrite_built_block_references((main_doc.get("Definition") or {}).get("Steps") or [], block_id_map)
    output_docs.append((f"{config.new_pb_name}.json", main_doc))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for fname, doc in output_docs:
            zout.writestr(fname.replace("/", "_"), json.dumps(doc, indent=2))

    return buf.getvalue(), duplicated_block_names


def rekey_built_workflow_definition(doc: SingleJson, *, new_id: str, new_name: str) -> None:
    """Assign fresh UUIDs to a built workflow, its steps, triggers, and internal parent links.

    Args:
        doc: Built workflow JSON document to re-key in place.
        new_id: New workflow UUID identifier.
        new_name: New workflow display name.

    """
    defn: SingleJson = doc["Definition"]
    defn["Identifier"] = new_id
    defn["OriginalWorkflowIdentifier"] = new_id
    defn["Name"] = new_name
    defn["IsEnable"] = False

    step_id_map: dict[str, str] = {}
    steps: list[SingleJson] = defn.get("Steps") or []
    _collect_and_assign_built_step_ids(steps, new_workflow_id=new_id, step_id_map=step_id_map)
    _remap_built_parent_step_links(steps, step_id_map=step_id_map)

    for trig in defn.get("Triggers") or []:
        if isinstance(trig, dict):
            trig["Identifier"] = str(uuid.uuid4())
            if "DefinitionIdentifier" in trig:
                trig["DefinitionIdentifier"] = new_id
            if trig.get("WorkflowName"):
                trig["WorkflowName"] = new_name

    _remap_built_widgets_and_overviews(doc, new_workflow_id=new_id, step_id_map=step_id_map)


def rewrite_built_block_references(steps: list[SingleJson], block_id_map: dict[str, str]) -> None:
    """Rewrite ``NestedWorkflowIdentifier`` parameters in built PascalCase steps.

    Args:
        steps: Built workflow step dictionaries to update recursively.
        block_id_map: Mapping of old block UUID to new block UUID.

    """
    for step in steps:
        if not isinstance(step, dict):
            continue
        parallel: list[SingleJson] = [p for p in (step.get("ParallelActions") or []) if isinstance(p, dict)]
        if parallel:
            rewrite_built_block_references(parallel, block_id_map)
        for param in step.get("Parameters") or []:
            if isinstance(param, dict) and param.get("Name") == NESTED_WORKFLOW_PARAM:
                cur_id: str = str(param.get("Value") or param.get("DefaultValue") or "")
                if cur_id in block_id_map:
                    new_id: str = block_id_map[cur_id]
                    param["Value"] = new_id
                    param["DefaultValue"] = new_id


def _remap_single_built_block_step(step: SingleJson, ctx: BlockLinkContext) -> None:
    for param in step.get("Parameters") or []:
        if not isinstance(param, dict) or param.get("Name") != NESTED_WORKFLOW_PARAM:
            continue
        cur_id: str = str(param.get("Value") or param.get("DefaultValue") or "")
        if not cur_id or cur_id in ctx.pushed_ids or cur_id in ctx.installed_ids:
            continue
        matched_id: str | None = _match_installed_block_id(step, cur_id, ctx)
        if matched_id:
            param["Value"] = matched_id
            param["DefaultValue"] = matched_id


def _match_installed_block_id(step: SingleJson, cur_id: str, ctx: BlockLinkContext) -> str | None:
    candidates: list[str] = []
    if cur_id in ctx.local_block_names_by_id:
        candidates.append(ctx.local_block_names_by_id[cur_id])
    for key in ("Name", "InstanceName", "ActionName"):
        val: Any = step.get(key)
        if isinstance(val, str) and val.strip():
            candidates.append(val.strip())
    for cand in candidates:
        matched: str | None = ctx.installed_blocks_by_name.get(cand.casefold())
        if matched:
            logger.info("Remapped shared block '%s' (%s -> %s) to existing instance block.", cand, cur_id, matched)
            return matched
    return None


def _apply_merged_category(merged: SingleJson, old_full: SingleJson, target_category: tuple[int, str] | None) -> None:
    if target_category is not None:
        merged["categoryId"] = target_category[0]
        merged["categoryName"] = target_category[1]
        return
    if "categoryId" in old_full:
        merged["categoryId"] = old_full["categoryId"]
    if "categoryName" in old_full:
        merged["categoryName"] = old_full["categoryName"]


def _reset_full_info_step_db_ids(step: SingleJson, *, zero_id: int | str, workflow_id: str) -> None:
    if "id" in step:
        step["id"] = zero_id
    step["parentWorkflowIdentifier"] = workflow_id
    for parallel in step.get("parallelActions") or []:
        if isinstance(parallel, dict):
            _reset_full_info_step_db_ids(parallel, zero_id=zero_id, workflow_id=workflow_id)


def _reset_full_info_overview_templates(merged: SingleJson, *, zero_id: int | str, workflow_id: str) -> None:
    for overview in merged.get("overviewTemplates") or []:
        if not isinstance(overview, dict):
            continue
        new_ov_id: str = str(uuid.uuid4())
        if "id" in overview:
            overview["id"] = zero_id
        overview["identifier"] = new_ov_id
        overview["playbookIdentifier"] = workflow_id
        for widget in overview.get("widgets") or []:
            if not isinstance(widget, dict):
                continue
            meta: SingleJson = widget["metadata"] if isinstance(widget.get("metadata"), dict) else widget
            if "id" in meta:
                meta["id"] = zero_id
            meta["identifier"] = str(uuid.uuid4())
            meta["templateIdentifier"] = new_ov_id


def _remap_single_full_info_step_params(step: SingleJson, block_remap: dict[str, str]) -> None:
    for param in step.get("parameters") or []:
        if not isinstance(param, dict) or param.get("name") != NESTED_WORKFLOW_PARAM:
            continue
        cur_val: str = str(param.get("value") or param.get("defaultValue") or "")
        if cur_val in block_remap:
            new_val: str = block_remap[cur_val]
            param["value"] = new_val
            if "defaultValue" in param:
                param["defaultValue"] = new_val


def _clone_block_documents(
    block_docs: list[SingleJson],
    config: CloneArchiveConfig,
) -> tuple[list[tuple[str, SingleJson]], dict[str, str], list[str]]:
    block_id_map: dict[str, str] = {}
    duplicated_names: list[str] = []
    output_docs: list[tuple[str, SingleJson]] = []
    known_names: set[str] = set(config.existing_names)
    used_in_batch: set[str] = {config.new_pb_name.casefold()}

    for bdoc in block_docs:
        old_b_id: str = str(bdoc["Definition"]["Identifier"])
        old_b_name: str = str(bdoc["Definition"]["Name"])
        new_b_id: str = str(uuid.uuid4())
        desired_b_name: str = f"{config.block_prefix.strip()} - {old_b_name}"
        if config.replace and desired_b_name.casefold() != old_b_name.strip().casefold():
            new_b_name: str = ensure_unique_name(desired_b_name, used_in_batch)
        else:
            new_b_name = ensure_unique_name(desired_b_name, known_names | used_in_batch)
        used_in_batch.add(new_b_name.casefold())
        known_names.add(new_b_name.casefold())
        block_id_map[old_b_id] = new_b_id
        duplicated_names.append(new_b_name)
        rekey_built_workflow_definition(bdoc, new_id=new_b_id, new_name=new_b_name)
        output_docs.append((f"{new_b_name}.json", bdoc))

    for _, bdoc in output_docs:
        rewrite_built_block_references((bdoc.get("Definition") or {}).get("Steps") or [], block_id_map)
    return output_docs, block_id_map, duplicated_names


def _collect_and_assign_built_step_ids(
    steps: list[SingleJson],
    *,
    new_workflow_id: str,
    step_id_map: dict[str, str],
) -> None:
    for step in steps:
        if not isinstance(step, dict):
            continue
        old_sid: str = str(step.get("Identifier") or "")
        new_sid: str = str(uuid.uuid4())
        if old_sid:
            step_id_map[old_sid] = new_sid
        step["Identifier"] = new_sid
        step["OriginalStepIdentifier"] = new_sid
        step["ParentWorkflowIdentifier"] = new_workflow_id
        for param in step.get("Parameters") or []:
            if isinstance(param, dict):
                if "ParentStepIdentifier" in param:
                    param["ParentStepIdentifier"] = new_sid
                if "ParentWorkflowIdentifier" in param:
                    param["ParentWorkflowIdentifier"] = new_workflow_id
        for parallel in step.get("ParallelActions") or []:
            if isinstance(parallel, dict):
                _collect_and_assign_built_step_ids([parallel], new_workflow_id=new_workflow_id, step_id_map=step_id_map)


def _remap_built_parent_step_links(steps: list[SingleJson], *, step_id_map: dict[str, str]) -> None:
    for step in steps:
        if not isinstance(step, dict):
            continue
        _remap_single_step_links(step, step_id_map)
        parallel: list[SingleJson] = [p for p in (step.get("ParallelActions") or []) if isinstance(p, dict)]
        if parallel:
            _remap_built_parent_step_links(parallel, step_id_map=step_id_map)


def _remap_single_step_links(step: SingleJson, step_id_map: dict[str, str]) -> None:
    raw_parent: Any = step.get("ParentStepIdentifier")
    if isinstance(raw_parent, str) and raw_parent:
        if ";" in raw_parent:
            step["ParentStepIdentifier"] = ";".join(step_id_map.get(part, part) for part in raw_parent.split(";"))
        elif raw_parent in step_id_map:
            step["ParentStepIdentifier"] = step_id_map[raw_parent]

    for key in ("ParentStepContainerId", "StartLoopStepIdentifier"):
        raw_val: Any = step.get(key)
        if isinstance(raw_val, str) and raw_val in step_id_map:
            step[key] = step_id_map[raw_val]

    parent_ids: Any = step.get("ParentStepIdentifiers")
    if isinstance(parent_ids, list):
        step["ParentStepIdentifiers"] = [step_id_map.get(str(pid), pid) for pid in parent_ids]

    _remap_previous_result_condition(step, step_id_map)

    for param in step.get("Parameters") or []:
        if isinstance(param, dict) and param.get("Name") == "EndLoopStepIdentifier":
            end_id: str = str(param.get("Value") or "")
            if end_id in step_id_map:
                param["Value"] = step_id_map[end_id]
                param["DefaultValue"] = step_id_map[end_id]


def _remap_previous_result_condition(step: SingleJson, step_id_map: dict[str, str]) -> None:
    raw_cond: Any = step.get("PreviousResultCondition")
    if not isinstance(raw_cond, str) or not raw_cond.strip() or raw_cond.strip() == "{}":
        return
    try:
        parsed: Any = json.loads(raw_cond)
    except json.JSONDecodeError:
        return
    if not isinstance(parsed, dict):
        return
    remapped: dict[str, Any] = {step_id_map.get(str(k), str(k)): v for k, v in parsed.items()}
    if remapped != parsed:
        step["PreviousResultCondition"] = json.dumps(remapped)


def _remap_built_widgets_and_overviews(doc: SingleJson, *, new_workflow_id: str, step_id_map: dict[str, str]) -> None:
    for widget in doc.get("WidgetTemplates") or []:
        if isinstance(widget, dict):
            _remap_widget_step_refs(widget, step_id_map)

    for ov_entry in doc.get("OverviewTemplatesDetails") or []:
        if isinstance(ov_entry, dict) and isinstance(ov_entry.get("OverviewTemplate"), dict):
            _remap_overview_template(ov_entry["OverviewTemplate"], new_workflow_id, step_id_map)

    defn: SingleJson = doc.get("Definition") or {}
    for ov_tmpl in defn.get("OverviewTemplates") or []:
        if isinstance(ov_tmpl, dict):
            _remap_overview_template(ov_tmpl, new_workflow_id, step_id_map)


def _remap_overview_template(overview: SingleJson, new_workflow_id: str, step_id_map: dict[str, str]) -> None:
    if "PlaybookDefinitionIdentifier" in overview:
        overview["PlaybookDefinitionIdentifier"] = new_workflow_id
    for widget in overview.get("Widgets") or []:
        if isinstance(widget, dict):
            _remap_widget_step_refs(widget, step_id_map)


def _remap_widget_step_refs(widget: SingleJson, step_id_map: dict[str, str]) -> None:
    for key in ("StepIdentifier", "BlockStepIdentifier"):
        raw_val: Any = widget.get(key)
        if isinstance(raw_val, str) and raw_val in step_id_map:
            widget[key] = step_id_map[raw_val]
