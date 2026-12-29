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

"""Playbook push staging, shared-block linking, and safe in-place replace helpers."""

from __future__ import annotations

import dataclasses
import json
import logging
import uuid
import zipfile
from typing import TYPE_CHECKING, Any

import typer

import mp.core.constants
import mp.core.file_utils
from mp.core.data_models.playbooks.meta.display_info import PlaybookType
from mp.core.data_models.playbooks.meta.metadata import PlaybookMetadata
from mp.dev_env.sub_commands.playbook.categories import (
    is_block_card,
    resolve_imported_canonical_name,
    resolve_or_create_category,
    strip_import_prefix,
)
from mp.dev_env.sub_commands.playbook.workflow_ops import (
    NESTED_WORKFLOW_PARAM,
    BlockLinkContext,
    merge_workflow_full_info,
    rekey_built_workflow_definition,
    remap_full_info_block_steps,
    remap_missing_built_block_links,
    rewrite_built_block_references,
)
from mp.dev_env.sub_commands.quick_actions import (
    IntegrationInstanceIndex,
    resolve_playbook_quick_actions_display_names_to_ids,
)

if TYPE_CHECKING:
    from pathlib import Path

    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient

logger: logging.Logger = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True, slots=True)
class PlaybookPushOptions:
    """Options controlling playbook push behavior on the target SOAR instance."""

    replace: bool = False
    folder: str | None = None
    enable: bool = False


@dataclasses.dataclass(frozen=True, slots=True)
class PlaybookStagingConfig:
    """Configuration for staging built playbooks before archiving."""

    installed_cards: list[SingleJson]
    local_block_names_by_id: dict[str, str]
    instance_index: IntegrationInstanceIndex | None = None
    rekey_blocks: bool = False


@dataclasses.dataclass(frozen=True, slots=True)
class FinalizePushContext:
    """Shared context for finalizing newly uploaded playbooks and blocks on SOAR."""

    before_cards: list[SingleJson]
    new_pb_cards: list[SingleJson]
    options: PlaybookPushOptions
    target_category: tuple[int, str] | None
    block_remap: dict[str, str]
    staging_to_delete: list[str]
    expected_names: set[str] | None = None


def collect_local_block_names_by_id(src: Path | None = None) -> dict[str, str]:
    """Collect a mapping of local block UUID to block display name when available.

    Args:
        src: Optional source directory containing non-built playbooks and blocks.

    Returns:
        dict[str, str]: Mapping from block identifier UUID to block display name.

    """
    mapping: dict[str, str] = {}
    if src is not None and src.is_dir():
        _collect_blocks_in_folder(src, mapping)
        return mapping

    playbooks_root: Path = mp.core.file_utils.create_or_get_playbooks_root_dir()
    for repo, folders in mp.core.constants.PLAYBOOKS_DIRS_NAMES_DICT.items():
        for folder in folders:
            source_folder: Path = (
                playbooks_root / folder
                if repo == mp.core.constants.COMMERCIAL_REPO_NAME
                else playbooks_root / repo / folder
            )
            if source_folder.is_dir():
                _collect_blocks_in_folder(source_folder, mapping)
    return mapping


def stage_built_playbooks_for_zip(
    built_paths: list[Path],
    staging_dir: Path,
    config: PlaybookStagingConfig,
) -> list[Path]:
    """Copy built playbook JSONs to staging_dir, remapping external block IDs and Quick Actions instances.

    Args:
        built_paths: Paths to built playbook/block JSON files.
        staging_dir: Temporary directory for staged JSON files.
        config: Staging configuration containing installed cards, local block names,
            optional Quick Actions instance index, and block re-keying toggle.

    Returns:
        list[Path]: Paths to staged built JSON files ready for archiving.

    Raises:
        typer.Exit: If any Quick Actions integration instance display name cannot be resolved.

    """
    parsed_docs: list[tuple[str, SingleJson]] = [
        (path.name, json.loads(path.read_text(encoding="utf-8"))) for path in built_paths
    ]
    ctx: BlockLinkContext | None = (
        _build_block_link_context(parsed_docs, config.installed_cards, config.local_block_names_by_id)
        if config.installed_cards
        else None
    )

    qa_errors: list[str] = []
    for _filename, doc in parsed_docs:
        if ctx is not None:
            remap_missing_built_block_links((doc.get("Definition") or {}).get("Steps") or [], ctx)
        if config.instance_index is not None:
            qa_errors.extend(resolve_playbook_quick_actions_display_names_to_ids(doc, config.instance_index))

    if qa_errors:
        for err in qa_errors:
            logger.error("%s", err)
        raise typer.Exit(1)

    if config.rekey_blocks:
        _rekey_staged_block_definitions(parsed_docs)

    staged_paths: list[Path] = []
    for filename, doc in parsed_docs:
        out_file: Path = staging_dir / filename
        out_file.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        staged_paths.append(out_file)

    return staged_paths


def _rekey_staged_block_definitions(parsed_docs: list[tuple[str, SingleJson]]) -> None:
    block_id_map: dict[str, str] = {}
    for _filename, doc in parsed_docs:
        defn: Any = doc.get("Definition")
        if not isinstance(defn, dict) or not is_block_card(defn):
            continue
        old_id: str = str(defn.get("Identifier") or "")
        name: str = str(defn.get("Name") or "")
        if not old_id or not name:
            continue
        new_id: str = str(uuid.uuid4())
        block_id_map[old_id] = new_id
        rekey_built_workflow_definition(doc, new_id=new_id, new_name=name, preserve_enable=True)

    if not block_id_map:
        return
    for _filename, doc in parsed_docs:
        rewrite_built_block_references((doc.get("Definition") or {}).get("Steps") or [], block_id_map)


def _build_block_link_context(
    parsed_docs: list[tuple[str, SingleJson]],
    installed_cards: list[SingleJson],
    local_block_names_by_id: dict[str, str],
) -> BlockLinkContext:
    pushed_ids: set[str] = {
        str((doc.get("Definition") or {}).get("Identifier") or "")
        for _, doc in parsed_docs
        if (doc.get("Definition") or {}).get("Identifier")
    }
    return BlockLinkContext(
        pushed_ids=pushed_ids,
        installed_ids={str(c["identifier"]) for c in installed_cards if c.get("identifier")},
        installed_blocks_by_name={
            str(c["name"]).strip().casefold(): str(c["identifier"])
            for c in installed_cards
            if is_block_card(c) and c.get("name") and c.get("identifier")
        },
        local_block_names_by_id=local_block_names_by_id,
    )


def push_playbook_with_options(
    backend_api: DevEnvClient,
    zip_path: Path,
    options: PlaybookPushOptions,
    *,
    pre_cards: list[SingleJson] | None = None,
) -> SingleJson:
    """Upload playbook ZIP and apply optional safe replace, folder placement, and auto-enable.

    Args:
        backend_api: Authenticated DevEnvClient instance.
        zip_path: Built playbook archive path.
        options: Push options (--replace, --folder, --enable).
        pre_cards: Optional pre-fetched list of installed playbooks before upload.

    Returns:
        SingleJson: Upload response from the backend.

    """
    if not options.replace and options.folder is None and not options.enable:
        return backend_api.upload_playbook(zip_path)

    before_cards: list[SingleJson] = pre_cards if pre_cards is not None else backend_api.list_playbooks()
    target_category: tuple[int, str] | None = (
        resolve_or_create_category(backend_api, options.folder, create_if_missing=True)
        if options.folder is not None
        else None
    )
    upload_res, _effective_ids, _replaced = upload_and_finalize_archive(
        backend_api,
        zip_path,
        before_cards=before_cards,
        options=options,
        target_category=target_category,
    )
    return upload_res


def upload_and_finalize_archive(
    backend_api: DevEnvClient,
    zip_path: Path,
    *,
    before_cards: list[SingleJson],
    options: PlaybookPushOptions,
    target_category: tuple[int, str] | None,
) -> tuple[SingleJson, list[str], bool]:
    """Upload a playbook ZIP archive and finalize blocks/playbooks with safe cleanup.

    Args:
        backend_api: Authenticated DevEnvClient instance.
        zip_path: Path to the playbook ZIP archive to upload.
        before_cards: Installed workflow cards captured prior to upload.
        options: Push/replace/enable options.
        target_category: Optional resolved ``(category_id, category_name)`` tuple.

    Returns:
        tuple[SingleJson, list[str], bool]: ``(upload_res, effective_pb_ids, any_replaced)``.

    """
    before_ids: set[str] = {str(c["identifier"]) for c in before_cards if c.get("identifier")}
    expected_names: set[str] | None = _extract_archive_workflow_names(zip_path)
    upload_res: SingleJson = backend_api.upload_playbook(zip_path)
    after_cards: list[SingleJson] = backend_api.list_playbooks()
    new_cards: list[SingleJson] = [
        c
        for c in after_cards
        if c.get("identifier")
        and str(c["identifier"]) not in before_ids
        and _matches_expected_archive_names(c, expected_names)
    ]

    new_block_cards: list[SingleJson] = [c for c in new_cards if is_block_card(c)]
    new_pb_cards: list[SingleJson] = [c for c in new_cards if not is_block_card(c)]
    staging_pbs_to_delete: list[str] = (
        _collect_matching_staging_playbook_ids(before_cards, new_pb_cards, expected_names) if options.replace else []
    )
    staging_blocks_to_delete: list[str] = []
    try:
        block_remap: dict[str, str] = {}
        active_before_cards: list[SingleJson] = before_cards
        if options.replace:
            block_remap = replace_existing_blocks_in_place(
                backend_api,
                before_cards=before_cards,
                new_block_cards=new_block_cards,
                staging_to_delete=staging_blocks_to_delete,
                expected_names=expected_names,
            )
            if any(saved_id not in before_ids for saved_id in block_remap.values()):
                staging_ids: set[str] = {str(c["identifier"]) for c in new_cards if c.get("identifier")}
                active_before_cards = [
                    c for c in backend_api.list_playbooks() if str(c.get("identifier") or "") not in staging_ids
                ]
                _refresh_block_remap_from_active_cards(
                    block_remap,
                    new_block_cards,
                    active_before_cards,
                    before_ids=before_ids,
                    expected_names=expected_names,
                )
            _remap_newly_pushed_blocks(backend_api, new_block_cards, block_remap)

        fin_ctx = FinalizePushContext(
            before_cards=active_before_cards,
            new_pb_cards=new_pb_cards,
            options=options,
            target_category=target_category,
            block_remap=block_remap,
            staging_to_delete=staging_pbs_to_delete,
            expected_names=expected_names,
        )
        effective_ids, any_replaced = finalize_pushed_playbooks(backend_api, fin_ctx)
    finally:
        _cleanup_staging_workflows(backend_api, staging_pbs_to_delete, staging_blocks_to_delete)

    return upload_res, effective_ids, any_replaced


def _cleanup_staging_workflows(
    backend_api: DevEnvClient,
    staging_pbs_to_delete: list[str],
    staging_blocks_to_delete: list[str],
) -> None:
    """Delete temporary staging playbooks before temporary staging blocks."""
    for label, ids in (("playbooks", staging_pbs_to_delete), ("blocks", staging_blocks_to_delete)):
        if not ids:
            continue
        try:
            backend_api.delete_playbooks(ids)
        except Exception as exc:  # ruff:ignore[blind-except]
            logger.warning("Failed to clean up temporary staging %s %s: %s", label, ids, exc)


def replace_existing_blocks_in_place(
    backend_api: DevEnvClient,
    *,
    before_cards: list[SingleJson],
    new_block_cards: list[SingleJson],
    staging_to_delete: list[str],
    expected_names: set[str] | None = None,
) -> dict[str, str]:
    """Replace existing server blocks in place and return temp-to-existing UUID remappings.

    Args:
        backend_api: Authenticated DevEnvClient instance.
        before_cards: Workflow cards installed prior to upload.
        new_block_cards: Newly imported block cards from this upload.
        staging_to_delete: Mutable list accumulating temporary IDs to delete in cleanup.
        expected_names: Optional set of case-folded workflow names present in the uploaded archive.

    Returns:
        dict[str, str]: Mapping from temporary imported block UUID to active preserved block UUID.

    """
    existing_blocks: dict[str, str] = {
        str(c["name"]).strip().casefold(): str(c["identifier"])
        for c in before_cards
        if is_block_card(c) and c.get("name") and c.get("identifier")
    }
    matched_pairs: list[tuple[str, str, str]] = []
    remap: dict[str, str] = {}
    start_len: int = len(staging_to_delete)
    for nb in new_block_cards:
        nb_id: str = str(nb["identifier"])
        canon_name: str = resolve_imported_canonical_name(str(nb["name"]), expected_names)
        existing_id: str | None = existing_blocks.get(canon_name.casefold())
        if existing_id is None:
            continue
        remap[nb_id] = existing_id
        matched_pairs.append((nb_id, existing_id, canon_name))
        if nb_id not in staging_to_delete:
            staging_to_delete.append(nb_id)

    ordered_pairs, new_fulls = _prepare_ordered_block_replacements(backend_api, matched_pairs)
    if len(ordered_pairs) > 1:
        added_ids: set[str] = set(staging_to_delete[start_len:])
        staging_to_delete[start_len:] = [nb_id for nb_id, _, _ in reversed(ordered_pairs) if nb_id in added_ids]

    before_ids: set[str] = {str(c["identifier"]) for c in before_cards if c.get("identifier")}
    staging_ids: set[str] = {str(c["identifier"]) for c in new_block_cards if c.get("identifier")}
    for idx, (nb_id, existing_id, canon_name) in enumerate(ordered_pairs):
        target_id: str = existing_blocks.get(canon_name.casefold(), existing_id)
        old_full: SingleJson = backend_api.get_playbook_full_info(target_id)
        new_full: SingleJson = new_fulls[nb_id] if nb_id in new_fulls else backend_api.get_playbook_full_info(nb_id)
        if remap:
            remap_full_info_block_steps(new_full.get("steps") or [], remap)
        merged: SingleJson = merge_workflow_full_info(old_full, new_full)
        saved: SingleJson = backend_api.save_playbook_definition(merged)
        saved_id: str = str(saved.get("identifier") or target_id) if isinstance(saved, dict) else target_id
        remap[nb_id] = saved_id
        existing_blocks[canon_name.casefold()] = saved_id
        logger.info("Replaced existing block '%s' (%s) in place.", canon_name, saved_id)
        if saved_id != target_id and idx + 1 < len(ordered_pairs):
            _refresh_active_block_ids(backend_api, existing_blocks, before_ids=before_ids, staging_ids=staging_ids)

    return remap


def finalize_pushed_playbooks(backend_api: DevEnvClient, ctx: FinalizePushContext) -> tuple[list[str], bool]:
    """Replace matching playbooks in place or configure newly uploaded playbooks.

    Args:
        backend_api: Authenticated DevEnvClient instance.
        ctx: Finalization context with cards, options, category, and block remappings.

    Returns:
        tuple[list[str], bool]: ``(effective_playbook_ids, any_replaced)``.

    """
    existing_pbs: dict[str, SingleJson] = {
        str(c["name"]).strip().casefold(): c
        for c in ctx.before_cards
        if not is_block_card(c) and c.get("name") and c.get("identifier")
    }
    effective_ids: list[str] = []
    any_replaced: bool = False
    for npb in ctx.new_pb_cards:
        npb_id: str = str(npb["identifier"])
        canon_name: str = resolve_imported_canonical_name(str(npb["name"]), ctx.expected_names)
        existing: SingleJson | None = existing_pbs.get(canon_name.casefold()) if ctx.options.replace else None
        if existing is not None:
            effective_ids.append(_replace_single_playbook_in_place(backend_api, npb_id, existing, ctx))
            any_replaced = True
        else:
            effective_ids.append(_configure_newly_pushed_playbook(backend_api, npb_id, ctx))
    return effective_ids, any_replaced


def _collect_blocks_in_folder(folder: Path, out_map: dict[str, str]) -> None:
    for child in folder.iterdir():
        if not child.is_dir() or not (child / "definition.yaml").is_file():
            continue
        try:
            meta: PlaybookMetadata = PlaybookMetadata.from_non_built_path(child)
        except ValueError:
            continue
        if meta.type_ is PlaybookType.BLOCK:
            out_map[meta.identifier] = meta.name


def _collect_matching_staging_playbook_ids(
    before_cards: list[SingleJson],
    new_pb_cards: list[SingleJson],
    expected_names: set[str] | None,
) -> list[str]:
    existing_pb_names: set[str] = {
        str(c["name"]).strip().casefold()
        for c in before_cards
        if not is_block_card(c) and c.get("name") and c.get("identifier")
    }
    staging_ids: list[str] = []
    for npb in new_pb_cards:
        npb_id: str = str(npb["identifier"])
        canon_name: str = resolve_imported_canonical_name(str(npb["name"]), expected_names)
        if canon_name.casefold() in existing_pb_names and npb_id not in staging_ids:
            staging_ids.append(npb_id)
    return staging_ids


def _prepare_ordered_block_replacements(
    backend_api: DevEnvClient,
    matched_pairs: list[tuple[str, str, str]],
) -> tuple[list[tuple[str, str, str]], dict[str, SingleJson]]:
    if len(matched_pairs) <= 1:
        return matched_pairs, {}
    new_fulls: dict[str, SingleJson] = {
        nb_id: backend_api.get_playbook_full_info(nb_id) for nb_id, _, _ in matched_pairs
    }
    return _order_matched_blocks_children_first(matched_pairs, new_fulls), new_fulls


def _order_matched_blocks_children_first(
    matched_pairs: list[tuple[str, str, str]],
    new_fulls: dict[str, SingleJson],
) -> list[tuple[str, str, str]]:
    pair_by_id: dict[str, tuple[str, str, str]] = {pair[0]: pair for pair in matched_pairs}
    deps_by_id: dict[str, list[str]] = {}
    for nb_id, _, _ in matched_pairs:
        referenced: set[str] = _extract_full_info_nested_block_ids(new_fulls[nb_id].get("steps") or [])
        deps_by_id[nb_id] = [dep_id for dep_id, _, _ in matched_pairs if dep_id != nb_id and dep_id in referenced]

    ordered: list[tuple[str, str, str]] = []
    visited: set[str] = set()
    visiting: set[str] = set()

    def _visit(block_id: str) -> None:
        if block_id in visited or block_id in visiting:
            return
        visiting.add(block_id)
        for dep_id in deps_by_id[block_id]:
            _visit(dep_id)
        visiting.remove(block_id)
        visited.add(block_id)
        ordered.append(pair_by_id[block_id])

    for nb_id, _, _ in matched_pairs:
        _visit(nb_id)
    return ordered


def _extract_full_info_nested_block_ids(steps: list[SingleJson]) -> set[str]:
    referenced: set[str] = set()
    for step in steps:
        if not isinstance(step, dict):
            continue
        for param in step.get("parameters") or []:
            if isinstance(param, dict) and param.get("name") == NESTED_WORKFLOW_PARAM:
                val: str = str(param.get("value") or param.get("defaultValue") or "")
                if val:
                    referenced.add(val)
        parallel: list[SingleJson] = [p for p in (step.get("parallelActions") or []) if isinstance(p, dict)]
        if parallel:
            referenced.update(_extract_full_info_nested_block_ids(parallel))
    return referenced


def _remap_newly_pushed_blocks(
    backend_api: DevEnvClient,
    new_block_cards: list[SingleJson],
    block_remap: dict[str, str],
) -> None:
    if not block_remap:
        return
    for nb in new_block_cards:
        nb_id: str = str(nb.get("identifier") or "")
        if not nb_id or nb_id in block_remap:
            continue
        cur_full: SingleJson = backend_api.get_playbook_full_info(nb_id)
        steps: list[SingleJson] = cur_full.get("steps") or []
        if not (_extract_full_info_nested_block_ids(steps) & block_remap.keys()):
            continue
        remap_full_info_block_steps(steps, block_remap)
        saved: SingleJson = backend_api.save_playbook_definition(cur_full)
        saved_id: str = str(saved.get("identifier") or nb_id) if isinstance(saved, dict) else nb_id
        if saved_id != nb_id:
            block_remap[nb_id] = saved_id


def _refresh_active_block_ids(
    backend_api: DevEnvClient,
    existing_blocks: dict[str, str],
    *,
    before_ids: set[str],
    staging_ids: set[str],
) -> None:
    for card in backend_api.list_playbooks():
        card_id: str = str(card.get("identifier") or "")
        if not card_id or card_id in staging_ids or card_id in before_ids or not is_block_card(card):
            continue
        name_cf: str = str(card.get("name") or "").strip().casefold()
        if name_cf:
            existing_blocks[name_cf] = card_id


def _refresh_block_remap_from_active_cards(
    block_remap: dict[str, str],
    new_block_cards: list[SingleJson],
    active_cards: list[SingleJson],
    *,
    before_ids: set[str],
    expected_names: set[str] | None,
) -> None:
    active_blocks_by_name: dict[str, str] = {
        str(c["name"]).strip().casefold(): str(c["identifier"])
        for c in active_cards
        if is_block_card(c) and c.get("name") and c.get("identifier")
    }
    for nb in new_block_cards:
        nb_id: str = str(nb.get("identifier") or "")
        if nb_id not in block_remap:
            continue
        canon_name: str = resolve_imported_canonical_name(str(nb["name"]), expected_names)
        latest_id: str | None = active_blocks_by_name.get(canon_name.casefold())
        if latest_id and latest_id != block_remap[nb_id] and latest_id not in before_ids:
            block_remap[nb_id] = latest_id


def _replace_single_playbook_in_place(
    backend_api: DevEnvClient,
    npb_id: str,
    existing: SingleJson,
    ctx: FinalizePushContext,
) -> str:
    if npb_id not in ctx.staging_to_delete:
        ctx.staging_to_delete.append(npb_id)
    existing_id: str = str(existing["identifier"])
    old_full: SingleJson = backend_api.get_playbook_full_info(existing_id)
    new_full: SingleJson = backend_api.get_playbook_full_info(npb_id)
    if ctx.block_remap:
        remap_full_info_block_steps(new_full.get("steps") or [], ctx.block_remap)
    merged: SingleJson = merge_workflow_full_info(
        old_full,
        new_full,
        target_category=ctx.target_category,
        force_enable=ctx.options.enable,
    )
    saved: SingleJson = backend_api.save_playbook_definition(merged)
    saved_id: str = str(saved.get("identifier") or existing_id) if isinstance(saved, dict) else existing_id
    if ctx.target_category is not None:
        backend_api.move_playbooks_to_category(ctx.target_category[0], [saved_id])
    logger.info("Replaced existing playbook '%s' (%s) in place.", existing.get("name"), saved_id)
    return saved_id


def _configure_newly_pushed_playbook(backend_api: DevEnvClient, npb_id: str, ctx: FinalizePushContext) -> str:
    if ctx.target_category is not None:
        backend_api.move_playbooks_to_category(ctx.target_category[0], [npb_id])
    if not ctx.options.enable and not ctx.block_remap:
        return npb_id
    cur_full: SingleJson = backend_api.get_playbook_full_info(npb_id)
    if ctx.block_remap:
        remap_full_info_block_steps(cur_full.get("steps") or [], ctx.block_remap)
    if ctx.options.enable:
        cur_full["isEnabled"] = True
    if ctx.target_category is not None:
        cur_full["categoryId"] = ctx.target_category[0]
        cur_full["categoryName"] = ctx.target_category[1]
    saved: SingleJson = backend_api.save_playbook_definition(cur_full)
    return str(saved.get("identifier") or npb_id) if isinstance(saved, dict) else npb_id


def _extract_archive_workflow_names(zip_path: Path) -> set[str] | None:
    if not zip_path.is_file():
        return None
    try:
        return _read_zip_workflow_names(zip_path) or None
    except (OSError, zipfile.BadZipFile, json.JSONDecodeError, UnicodeDecodeError):
        return None


def _read_zip_workflow_names(zip_path: Path) -> set[str]:
    names: set[str] = set()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if not info.filename.endswith(".json"):
                continue
            doc: Any = json.loads(zf.read(info).decode("utf-8"))
            defn: Any = doc.get("Definition") if isinstance(doc, dict) else None
            raw_name: Any = defn.get("Name") if isinstance(defn, dict) else None
            if isinstance(raw_name, str) and raw_name.strip():
                names.add(raw_name.strip().casefold())
                names.add(strip_import_prefix(raw_name).casefold())
    return names


def _matches_expected_archive_names(card: SingleJson, expected_names: set[str] | None) -> bool:
    if expected_names is None:
        return True
    raw_name: str = str(card.get("name") or "").strip()
    if not raw_name:
        return False
    canonical: str = resolve_imported_canonical_name(raw_name, expected_names)
    if raw_name.casefold() in expected_names or canonical.casefold() in expected_names:
        return True
    logger.debug("Ignoring concurrently created workflow '%s' not present in uploaded archive.", raw_name)
    return False
