# Copyright 2025 Google LLC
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

import dataclasses
import logging
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

import mp.core.utils
from mp.dev_env.sub_commands.playbook import push_ops, utils
from mp.dev_env.sub_commands.push import push_app
from mp.dev_env.sub_commands.quick_actions import (
    IntegrationInstanceIndex,
    LazyInstanceIndex,
    built_playbook_files_need_quick_actions_push,
)
from mp.dev_env.utils import get_backend_api, load_dev_env_config
from mp.telemetry import track_command

logger: logging.Logger = logging.getLogger(__name__)


if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient


@push_app.command(name="playbook")
@track_command
def push_playbook(  # ruff:ignore[too-many-arguments]
    playbook: Annotated[
        str,
        typer.Argument(help="Playbook to build and push."),
    ],
    src: Annotated[
        Path | None,
        typer.Option(help="Source folder, where the content will be pushed from."),
    ] = None,
    *,
    include_blocks: Annotated[
        bool,
        typer.Option(help="Push all playbook dependent blocks."),
    ] = False,
    replace: Annotated[
        bool,
        typer.Option(
            "--replace",
            help="Safely replace existing playbook and shared blocks in place without duplicates.",
        ),
    ] = False,
    folder: Annotated[
        str | None,
        typer.Option("--folder", help="Push playbook into a specific SOAR folder (created if missing)."),
    ] = None,
    enable: Annotated[
        bool,
        typer.Option("--enable", help="Automatically enable the pushed playbook on the SOAR platform."),
    ] = False,
    keep_zip: Annotated[
        bool,
        typer.Option("--keep-zip", help="Keep the playbook zip file after pushing."),
    ] = False,
) -> None:
    """Build and push playbook to the SOAR environment.

    Args:
        playbook: The playbook to build and push.
        src: Source folder, where the content will be pushed from.
        include_blocks: Push all playbook-dependent blocks.
        replace: Replace existing playbook and blocks in place instead of creating duplicates.
        folder: Target SOAR folder (category) name to place the playbook into.
        enable: Enable the pushed playbook on SOAR after upload.
        keep_zip: Keep the playbook zip file after pushing.

    Raises:
        typer.Exit: If the build or upload fails.

    """
    playbook_path: Path = utils.get_playbook_path_by_name(playbook, src=src)
    dependent_block_ids: set[str] = mp.core.utils.get_playbook_dependent_blocks_ids(playbook_path)

    contents_to_push: set[str] = {playbook}
    if include_blocks and dependent_block_ids:
        contents_to_push.update(utils.get_block_names_by_ids(dependent_block_ids, src=src))

    utils.build_playbook(contents_to_push, src=src)
    options = push_ops.PlaybookPushOptions(replace=replace, folder=folder, enable=enable)
    needs_pre_cards: bool = bool(dependent_block_ids) or replace or folder is not None or enable

    zip_path: Path | None = None
    try:
        zip_path, result = _package_and_upload_playbook(
            playbook,
            contents_to_push,
            options=options,
            src=src,
            needs_pre_cards=needs_pre_cards,
        )
        logger.info("Upload result for %s: %s", zip_path.stem, result)
        logger.info("✅ Playbook %s pushed successfully.", zip_path.stem)
    except typer.Exit:
        raise
    except Exception as e:
        logger.exception("Upload failed for %s", playbook)
        raise typer.Exit(1) from e
    finally:
        if not keep_zip and zip_path is not None and zip_path.exists():
            zip_path.unlink()


def _package_and_upload_playbook(
    playbook: str,
    contents_to_push: set[str],
    *,
    options: push_ops.PlaybookPushOptions,
    src: Path | None,
    needs_pre_cards: bool,
) -> tuple[Path, SingleJson]:
    config: SingleJson = load_dev_env_config()
    backend_api: DevEnvClient = get_backend_api(config)
    pre_cards: list[SingleJson] | None = backend_api.list_playbooks() if needs_pre_cards else None
    local_block_names: dict[str, str] = push_ops.collect_local_block_names_by_id(src=src) if pre_cards else {}
    staging_config = push_ops.PlaybookStagingConfig(
        installed_cards=pre_cards or [],
        local_block_names_by_id=local_block_names,
        rekey_blocks=options.replace,
    )
    zip_path: Path = _prepare_playbook_zip(
        playbook,
        contents_to_push,
        backend_api=backend_api,
        staging_config=staging_config,
    )
    result: SingleJson = push_ops.push_playbook_with_options(backend_api, zip_path, options, pre_cards=pre_cards)
    return zip_path, result


def _prepare_playbook_zip(
    main_playbook: str,
    content_names: set[str],
    *,
    backend_api: DevEnvClient | None = None,
    staging_config: push_ops.PlaybookStagingConfig | None = None,
) -> Path:
    built_paths: list[Path] = [utils.get_built_playbook_path(p) for p in content_names]
    cfg: push_ops.PlaybookStagingConfig = staging_config or push_ops.PlaybookStagingConfig(
        installed_cards=[],
        local_block_names_by_id={},
    )
    needs_qa: bool = built_playbook_files_need_quick_actions_push(built_paths)
    if not cfg.installed_cards and not needs_qa and not cfg.rekey_blocks:
        zip_path: Path = utils.zip_built_playbook(main_playbook, built_paths)
        logger.info("Zipped built playbooks at %s", zip_path)
        return zip_path

    instance_index: IntegrationInstanceIndex | None = (
        LazyInstanceIndex(backend_api=backend_api, context="playbook push", default_empty=True).get()
        if needs_qa and backend_api is not None
        else None
    )
    if instance_index is not None:
        cfg = dataclasses.replace(cfg, instance_index=instance_index)

    with tempfile.TemporaryDirectory() as tmp_dir:
        staged_paths: list[Path] = push_ops.stage_built_playbooks_for_zip(
            built_paths,
            Path(tmp_dir),
            cfg,
        )
        out_zip: Path = built_paths[0].parent / f"{main_playbook}.zip"
        temp_zip: Path = utils.zip_built_playbook(main_playbook, staged_paths)
        out_zip.write_bytes(temp_zip.read_bytes())
        logger.info("Zipped built playbooks at %s", out_zip)
        return out_zip
