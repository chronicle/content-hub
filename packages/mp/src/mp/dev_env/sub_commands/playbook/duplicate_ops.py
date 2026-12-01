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

"""Server-side playbook and nested-block duplication helpers (with optional in-place replace)."""

from __future__ import annotations

import base64
import dataclasses
import logging
import tempfile
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from mp.dev_env.sub_commands.playbook.categories import (
    ensure_unique_name,
    find_card_by_name_or_id,
    resolve_or_create_category,
)
from mp.dev_env.sub_commands.playbook.push_ops import (
    PlaybookPushOptions,
    upload_and_finalize_archive,
)
from mp.dev_env.sub_commands.playbook.workflow_ops import (
    CloneArchiveConfig,
    assemble_cloned_archive,
    split_exported_playbook_docs,
)

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient

logger: logging.Logger = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True, slots=True)
class PlaybookDuplicateOptions:
    """Options controlling server-side playbook and optional block duplication."""

    playbook: str
    new_name: str | None = None
    target_folder: str | None = None
    duplicate_blocks: bool = False
    block_prefix: str | None = None
    enable: bool = False
    replace: bool = False


def duplicate_playbook_on_soar(backend_api: DevEnvClient, options: PlaybookDuplicateOptions) -> SingleJson:
    """Duplicate an installed playbook (and optionally its nested blocks) into a target folder.

    When ``options.replace`` is True, any existing playbook or duplicated block matching the
    computed target name is updated in place (preserving its server UUID and avoiding duplicates).

    Args:
        backend_api: Authenticated DevEnvClient instance.
        options: Duplication options (source playbook, folder, block duplication, enable, replace).

    Returns:
        SingleJson: Summary containing duplicated playbook name, IDs, folder, blocks, and replace flag.

    """
    cards: list[SingleJson] = backend_api.list_playbooks()
    src_card: SingleJson = find_card_by_name_or_id(options.playbook, cards)
    target_category: tuple[int, str] | None = _resolve_duplicate_category(
        backend_api,
        src_card=src_card,
        target_folder=options.target_folder,
    )
    existing_names: set[str] = {str(c["name"]).strip().casefold() for c in cards if c.get("name")}
    final_pb_name: str = _resolve_duplicate_playbook_name(
        src_name=str(src_card["name"]),
        options=options,
        target_category=target_category,
        existing_names=existing_names,
    )
    existing_names.add(final_pb_name.casefold())

    dup_zip_bytes, duplicated_blocks = _export_and_clone_zip(
        backend_api,
        src_card=src_card,
        new_pb_name=final_pb_name,
        options=options,
        existing_names=existing_names,
    )
    effective_pb_ids, replaced = _upload_duplicated_zip_and_configure(
        backend_api,
        dup_zip_bytes=dup_zip_bytes,
        before_cards=cards,
        target_category=target_category,
        options=options,
    )
    return {
        "playbook_name": final_pb_name,
        "playbook_identifiers": effective_pb_ids,
        "folder": target_category[1] if target_category else None,
        "duplicated_blocks": duplicated_blocks,
        "replaced": replaced,
    }


def _resolve_duplicate_category(
    backend_api: DevEnvClient,
    *,
    src_card: SingleJson,
    target_folder: str | None,
) -> tuple[int, str] | None:
    folder_name: str | None = target_folder or (str(src_card["categoryName"]) if src_card.get("categoryName") else None)
    if not folder_name:
        return None
    return resolve_or_create_category(backend_api, folder_name, create_if_missing=True)


def _resolve_duplicate_playbook_name(
    *,
    src_name: str,
    options: PlaybookDuplicateOptions,
    target_category: tuple[int, str] | None,
    existing_names: set[str],
) -> str:
    desired_base: str = (
        options.new_name.strip()
        if options.new_name
        else (
            f"{target_category[1]} - {src_name}" if target_category and options.target_folder else f"Copy of {src_name}"
        )
    )
    if options.replace:
        if desired_base.casefold() == src_name.strip().casefold():
            logger.error(
                "Cannot replace source playbook '%s' with itself; pass --new-name or a different --target-folder.",
                src_name,
            )
            raise typer.Exit(1)
        return desired_base
    return ensure_unique_name(desired_base, existing_names)


def _export_and_clone_zip(
    backend_api: DevEnvClient,
    *,
    src_card: SingleJson,
    new_pb_name: str,
    options: PlaybookDuplicateOptions,
    existing_names: set[str],
) -> tuple[bytes, list[str]]:
    src_id: str = str(src_card["identifier"])
    src_name: str = str(src_card["name"])
    exported: SingleJson = backend_api.download_playbook(src_id)
    raw_zip: bytes = base64.b64decode(exported["blob"])
    prefix: str = options.block_prefix or options.target_folder or "Copy of"
    main_doc, block_docs = split_exported_playbook_docs(raw_zip, src_id, src_name)
    clone_cfg = CloneArchiveConfig(
        new_pb_name=new_pb_name,
        duplicate_blocks=options.duplicate_blocks,
        block_prefix=prefix,
        existing_names=existing_names,
        replace=options.replace,
    )
    return assemble_cloned_archive(main_doc, block_docs, clone_cfg)


def _upload_duplicated_zip_and_configure(
    backend_api: DevEnvClient,
    *,
    dup_zip_bytes: bytes,
    before_cards: list[SingleJson],
    target_category: tuple[int, str] | None,
    options: PlaybookDuplicateOptions,
) -> tuple[list[str], bool]:
    push_opts = PlaybookPushOptions(
        replace=options.replace,
        folder=target_category[1] if target_category else None,
        enable=options.enable,
    )
    with tempfile.TemporaryDirectory() as tmp_dir:
        zip_path: Path = Path(tmp_dir) / f"dup_{uuid.uuid4().hex[:8]}.zip"
        zip_path.write_bytes(dup_zip_bytes)
        _, effective_pb_ids, replaced = upload_and_finalize_archive(
            backend_api,
            zip_path,
            before_cards=before_cards,
            options=push_opts,
            target_category=target_category,
        )
    return effective_pb_ids, replaced
