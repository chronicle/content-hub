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

import logging
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

import mp.core.file_utils
from mp.dev_env.sub_commands.integration import utils
from mp.dev_env.sub_commands.pull import pull_app
from mp.dev_env.utils import get_backend_api, load_dev_env_config
from mp.telemetry import track_command

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient

logger: logging.Logger = logging.getLogger(__name__)


@pull_app.command(name="integration")
@track_command
def pull_integration(
    integration: Annotated[
        str,
        typer.Argument(help="Integration to pull and deconstruct."),
    ],
    dst: Annotated[
        Path | None,
        typer.Option(help="Destination folder, where the content will be pulled to."),
    ] = None,
    *,
    keep_zip: Annotated[
        bool,
        typer.Option("--keep-zip", help="Keep the integration zip file after pulling."),
    ] = False,
    is_staging: Annotated[
        bool,
        typer.Option("--staging", help="Pull the integration from staging."),
    ] = False,
) -> None:
    """Pull and deconstruct an integration from the dev environment.

    Args:
        integration: The integration to pull and deconstruct.
        dst: Destination folder.
        keep_zip: Keep the integration zip file after pulling.
        is_staging: Pull the integration from staging mode.

    Raises:
        typer.Exit: If the integration pull fails.

    """
    zip_path: Path | None = None
    if dst is None:
        dst = mp.core.file_utils.common.utils.create_or_get_download_dir()
    else:
        dst.mkdir(parents=True, exist_ok=True)

    try:
        zip_path = _pull_integration_zip_from_soar(integration, dst, is_staging=is_staging)
        deconstruct_integration: Path = _deconstruct_integration(zip_path, dst)
        logger.info(
            "✅ Integration %s pulled successfully to %s.",
            integration,
            deconstruct_integration,
        )

    except typer.Exit:
        raise

    except Exception as e:
        logger.exception("Pull failed for %s", integration)
        raise typer.Exit(1) from e

    finally:
        if not keep_zip and zip_path is not None and zip_path.exists():
            zip_path.unlink()


def _pull_integration_zip_from_soar(integration: str, dst: Path, *, is_staging: bool = False) -> Path:
    config: SingleJson = load_dev_env_config()
    backend_api: DevEnvClient = get_backend_api(config)
    data: bytes = backend_api.download_integration(integration, is_staging=is_staging)
    return utils.save_integration_as_zip(integration, data, dst)


def _deconstruct_integration(zip_path: Path, dst: Path) -> Path:
    with tempfile.TemporaryDirectory() as tmp_dir:
        temp_path: Path = Path(tmp_dir)
        unzipped_integration_path: Path = utils.unzip_integration(
            zip_path,
            temp_path,
        )
        return utils.deconstruct_integration(unzipped_integration_path, dst)
