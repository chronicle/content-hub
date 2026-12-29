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

import logging
from typing import TYPE_CHECKING, Annotated

import typer

from mp.dev_env.sub_commands.duplicate import duplicate_app
from mp.dev_env.sub_commands.playbook import duplicate_ops
from mp.dev_env.utils import get_backend_api, load_dev_env_config
from mp.telemetry import track_command

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient

logger: logging.Logger = logging.getLogger(__name__)


@duplicate_app.command(name="playbook")
@track_command
def duplicate_playbook(  # ruff:ignore[too-many-arguments]
    playbook: Annotated[
        str,
        typer.Argument(help="Installed playbook name or identifier to duplicate."),
    ],
    *,
    target_folder: Annotated[
        str | None,
        typer.Option(
            "--target-folder",
            "--folder",
            help="Target SOAR folder (category) for the duplicated playbook (created if missing).",
        ),
    ] = None,
    new_name: Annotated[
        str | None,
        typer.Option("--new-name", help="Custom display name for the duplicated playbook."),
    ] = None,
    duplicate_blocks: Annotated[
        bool,
        typer.Option("--duplicate-blocks", help="Also duplicate all nested blocks and update block references."),
    ] = False,
    block_prefix: Annotated[
        str | None,
        typer.Option(
            "--block-prefix",
            help="Optional prefix for duplicated block names when --duplicate-blocks is set.",
        ),
    ] = None,
    enable: Annotated[
        bool,
        typer.Option("--enable", help="Automatically enable the duplicated playbook on the SOAR platform."),
    ] = False,
    replace: Annotated[
        bool,
        typer.Option(
            "--replace",
            help="Safely replace an existing target playbook (and duplicated blocks) in place without duplicates.",
        ),
    ] = False,
) -> None:
    """Duplicate an installed playbook on SOAR, optionally duplicating its dependent blocks.

    Args:
        playbook: Source playbook name or identifier on the SOAR platform.
        target_folder: Optional target folder (category) to place the duplicate into.
        new_name: Optional custom name for the duplicated playbook.
        duplicate_blocks: Duplicate dependent blocks and rewrite references in the playbook.
        block_prefix: Optional prefix for duplicated block names.
        enable: Enable the duplicated playbook after creation.
        replace: Replace an existing target playbook (and duplicated blocks) in place.

    Raises:
        typer.Exit: If duplication fails.

    """
    options = duplicate_ops.PlaybookDuplicateOptions(
        playbook=playbook,
        new_name=new_name,
        target_folder=target_folder,
        duplicate_blocks=duplicate_blocks,
        block_prefix=block_prefix,
        enable=enable,
        replace=replace,
    )
    try:
        _execute_duplicate_playbook(options)
    except typer.Exit:
        raise
    except Exception as e:
        logger.exception("Duplication failed for %s", playbook)
        raise typer.Exit(1) from e


def _execute_duplicate_playbook(options: duplicate_ops.PlaybookDuplicateOptions) -> None:
    config: SingleJson = load_dev_env_config()
    backend_api: DevEnvClient = get_backend_api(config)
    summary: SingleJson = duplicate_ops.duplicate_playbook_on_soar(backend_api, options)
    logger.info(
        "✅ Duplicated playbook '%s' -> '%s' (folder=%s, replaced=%s, duplicated_blocks=%s).",
        options.playbook,
        summary.get("playbook_name"),
        summary.get("folder"),
        summary.get("replaced"),
        summary.get("duplicated_blocks"),
    )
