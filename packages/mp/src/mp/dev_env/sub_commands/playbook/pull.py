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
import json
import logging
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer

import mp.core.file_utils
from mp.dev_env.sub_commands.playbook import categories, utils
from mp.dev_env.sub_commands.pull import pull_app
from mp.dev_env.sub_commands.quick_actions import (
    IntegrationInstanceIndex,
    LazyInstanceIndex,
    built_playbook_has_quick_actions,
    replace_playbook_quick_actions_ids_with_display_names,
)
from mp.dev_env.utils import get_backend_api, load_dev_env_config
from mp.telemetry import track_command

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient

logger: logging.Logger = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True, slots=True)
class _PullTarget:
    playbook_name: str
    playbook_id: str
    dst: Path
    include_blocks: bool
    keep_zip: bool


@pull_app.command(name="playbook")
@track_command
def pull_playbook(
    playbook: Annotated[
        str | None,
        typer.Argument(help="Playbook to pull and deconstruct (optional if --folder is set)."),
    ] = None,
    dst: Annotated[
        Path | None,
        typer.Option(
            help="Destination folder. the 'download' directory in content-hub repo.",
        ),
    ] = None,
    *,
    folder: Annotated[
        str | None,
        typer.Option("--folder", help="Pull playbook(s) from a specific SOAR folder (category)."),
    ] = None,
    include_blocks: Annotated[
        bool,
        typer.Option(help="Pull all playbook dependent blocks."),
    ] = False,
    keep_zip: Annotated[
        bool,
        typer.Option(help="Keep the zip file after pulling."),
    ] = False,
) -> None:
    """Pull and deconstruct one or more playbooks from the SOAR environment.

    Args:
        playbook: The playbook name or identifier to pull (or None to pull all in --folder).
        dst: Destination folder.
        folder: Optional SOAR folder (category) name filter.
        include_blocks: Pull all playbook-dependent blocks.
        keep_zip: Keep the zip file after pulling.

    Raises:
        typer.Exit: If the playbook or folder is not found, or if arguments are missing.

    """
    if playbook is None and folder is None:
        logger.error("Provide a playbook name or specify '--folder' to pull all playbooks in a folder.")
        raise typer.Exit(1)

    if dst is None:
        dst = mp.core.file_utils.common.utils.create_or_get_download_dir()
    else:
        dst.mkdir(parents=True, exist_ok=True)

    config: SingleJson = load_dev_env_config()
    backend_api: DevEnvClient = get_backend_api(config)
    installed_cards: list[SingleJson] = backend_api.list_playbooks()

    targets: list[tuple[str, str]] = _resolve_pull_targets(
        backend_api,
        playbook=playbook,
        folder=folder,
        installed_cards=installed_cards,
    )

    instance_loader = LazyInstanceIndex(backend_api=backend_api, context="playbook pull")
    for target_name, target_id in targets:
        target = _PullTarget(
            playbook_name=target_name,
            playbook_id=target_id,
            dst=dst,
            include_blocks=include_blocks,
            keep_zip=keep_zip,
        )
        _pull_single_playbook_target(backend_api, target, instance_loader=instance_loader)


def _resolve_pull_targets(
    backend_api: DevEnvClient,
    *,
    playbook: str | None,
    folder: str | None,
    installed_cards: list[SingleJson],
) -> list[tuple[str, str]]:
    if folder is not None:
        categories.resolve_or_create_category(backend_api, folder, create_if_missing=False)

    if playbook is not None:
        playbook_id: str = utils.find_playbook_identifier(playbook, installed_cards, folder=folder)
        matched_name: str = next(
            (str(c["name"]) for c in installed_cards if str(c.get("identifier")) == playbook_id and c.get("name")),
            playbook,
        )
        return [(matched_name, playbook_id)]

    folder_name: str = folder or ""
    folder_cards: list[SingleJson] = categories.filter_cards_by_folder(
        installed_cards,
        folder_name,
        include_blocks=False,
    )
    if not folder_cards:
        logger.warning("No playbooks found in folder '%s'.", folder_name)
        return []

    return [(str(c["name"]), str(c["identifier"])) for c in folder_cards if c.get("name") and c.get("identifier")]


def _pull_single_playbook_target(
    backend_api: DevEnvClient,
    target: _PullTarget,
    *,
    instance_loader: LazyInstanceIndex | None = None,
) -> None:
    zip_path: Path | None = None
    try:
        zip_path = _download_and_extract_target(backend_api, target, instance_loader=instance_loader)
        logger.info("✅ Playbook %s pulled successfully.", target.playbook_name)
    except typer.Exit:
        raise
    except Exception as e:
        logger.exception("Download failed for %s", target.playbook_name)
        raise typer.Exit(1) from e
    finally:
        if not target.keep_zip and zip_path is not None and zip_path.exists():
            zip_path.unlink()


def _download_and_extract_target(
    backend_api: DevEnvClient,
    target: _PullTarget,
    *,
    instance_loader: LazyInstanceIndex | None = None,
) -> Path:
    data_json: SingleJson = backend_api.download_playbook(target.playbook_id)
    zip_path: Path = utils.save_playbook_as_zip(target.playbook_name, data_json, target.dst)
    _deconstruct_playbook(
        zip_path, target.dst, target.playbook_name, target.playbook_id, instance_loader=instance_loader
    )
    if target.include_blocks:
        _deconstruct_blocks(zip_path, target.dst, target.playbook_name, instance_loader=instance_loader)
    return zip_path


def _deconstruct_playbook(
    zip_path: Path,
    dst: Path,
    playbook: str,
    playbook_id: str = "",
    *,
    instance_loader: LazyInstanceIndex | None = None,
) -> None:
    with tempfile.TemporaryDirectory() as tmp_dir:
        temp_path: Path = Path(tmp_dir)
        playbook_file: list[Path] = utils.unzip_playbooks(zip_path, temp_path, include_playbook=playbook)
        selected: Path | None = (
            playbook_file[0]
            if playbook_file
            else _select_main_playbook_file(utils.unzip_playbooks(zip_path, temp_path), playbook, playbook_id)
        )
        if selected is None:
            logger.error("Playbook '%s' (%s) not found in exported archive %s.", playbook, playbook_id, zip_path.name)
            raise typer.Exit(1)
        _normalize_quick_actions_for_pull(selected, instance_loader)
        utils.deconstruct_playbook(selected, dst)


def _select_main_playbook_file(candidates: list[Path], playbook_name: str, playbook_id: str) -> Path | None:
    name_cf: str = playbook_name.strip().casefold()
    name_match: Path | None = None
    for candidate in candidates:
        try:
            doc: Any = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        defn: Any = doc.get("Definition") if isinstance(doc, dict) else None
        if not isinstance(defn, dict):
            continue
        if playbook_id and str(defn.get("Identifier") or "") == playbook_id:
            return candidate
        if name_match is None and name_cf and str(defn.get("Name") or "").strip().casefold() == name_cf:
            name_match = candidate
    return name_match


def _deconstruct_blocks(
    zip_path: Path,
    dst: Path,
    playbook: str,
    *,
    instance_loader: LazyInstanceIndex | None = None,
) -> None:
    with tempfile.TemporaryDirectory() as tmp_dir:
        temp_path: Path = Path(tmp_dir)
        all_built_files: list[Path] = utils.unzip_playbooks(zip_path, temp_path, exclude_playbook=playbook)
        for built_file in all_built_files:
            _normalize_quick_actions_for_pull(built_file, instance_loader)
            utils.deconstruct_playbook(built_file, dst)


def _normalize_quick_actions_for_pull(built_file: Path, instance_loader: LazyInstanceIndex | None) -> None:
    if instance_loader is None:
        return
    try:
        doc: Any = json.loads(built_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(doc, dict) or not built_playbook_has_quick_actions(doc):
        return
    index: IntegrationInstanceIndex | None = instance_loader.get()
    if index is not None and replace_playbook_quick_actions_ids_with_display_names(doc, index):
        built_file.write_text(json.dumps(doc), encoding="utf-8")
