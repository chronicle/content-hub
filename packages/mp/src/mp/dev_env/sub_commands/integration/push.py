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
from pathlib import Path  # ruff:ignore[typing-only-standard-library-import]
from typing import TYPE_CHECKING, Annotated

import typer

import mp.core.config
from mp.dev_env.errors import BuildFailedError, DevEnvError, IntegrationNotFoundError, UploadFailedError
from mp.dev_env.models import DeployedIntegration
from mp.dev_env.sub_commands.push import push_app
from mp.dev_env.utils import get_backend_api, load_dev_env_config
from mp.telemetry import track_command

from . import utils
from .minor_version_bump import minor_version_bump

logger: logging.Logger = logging.getLogger(__name__)


if TYPE_CHECKING:
    from collections.abc import Callable

    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient


@push_app.command(name="integration")
@track_command
def push_integration(
    integration: Annotated[
        str,
        typer.Argument(help="Integration to build and push."),
    ],
    src: Annotated[
        Path | None,
        typer.Option(help="Source folder, where the content will be pushed from."),
    ] = None,
    *,
    is_staging: Annotated[
        bool,
        typer.Option("--staging", help="Push integration into staging mode."),
    ] = False,
    custom: Annotated[
        bool,
        typer.Option(help="Push integration from the custom repository."),
    ] = False,
    keep_zip: Annotated[
        bool,
        typer.Option("--keep-zip", help="Keep the integration zip file after pushing."),
    ] = False,
) -> None:
    """Build and push an integration to the dev environment.

    Args:
        integration: The integration to build and push.
        src: Source folder, where the content will be pushed from.
        is_staging: Add this option to push integration into staging mode.
        custom: Add this option to push integration from the custom repository.
        keep_zip: Keep the integration zip file after pushing.

    Raises:
        typer.Exit: If the build or upload fails.

    """
    config: SingleJson = load_dev_env_config()
    backend_api: DevEnvClient = get_backend_api(config)
    try:
        deploy_integration(
            integration,
            client=backend_api,
            is_staging=is_staging,
            src=src,
            custom=custom,
            keep_zip=keep_zip,
        )
    except DevEnvError as e:
        logger.exception("Push failed for %s: %s", integration, e.message)
        raise typer.Exit(1) from e

    logger.info("✅ Integration pushed successfully.")


def deploy_integration(  # ruff:ignore[too-many-arguments]
    integration: str,
    *,
    client: DevEnvClient,
    is_staging: bool,
    src: Path | None = None,
    custom: bool = False,
    keep_zip: bool = False,
) -> DeployedIntegration:
    """Build, zip, and upload a local integration with an authenticated client.

    Unlike the `mp push integration` command, this helper sends no telemetry,
    does not log in again, restores the persisted runtime configuration that
    the build step mutates (quiet, verbose, custom src and dst), and raises
    typed errors that carry a user-facing message.

    Args:
        integration: The integration folder name to build and upload.
        client: An authenticated dev-env backend client.
        is_staging: Whether to upload into Staging instead of Production.
        src: Optional custom source folder to build from.
        custom: Whether to resolve the integration from the custom repository.
        keep_zip: Whether to keep the zip file after uploading.

    Returns:
        The deployed integration identifier, target mode, and built directory.

    Raises:
        UploadFailedError: If the backend rejects the package.

    """
    snapshot: _RuntimeConfigSnapshot = _RuntimeConfigSnapshot.capture()
    try:
        source_path: Path = _find_integration_source(integration, src=src, custom=custom)
        identifier: str = _read_integration_identifier(source_path)
        _build_integration(integration, src=src, custom=custom)
        built_dir, zip_path = _bump_and_zip(identifier, source_path, src=src, custom=custom)
    finally:
        snapshot.restore()

    logger.info("Zipped built integration at %s", zip_path)
    try:
        details: SingleJson = client.get_integration_details(zip_path, is_staging=is_staging)
        remote_identifier: str = str(details.get("identifier") or identifier)
        result: SingleJson = client.upload_integration(zip_path, remote_identifier, is_staging=is_staging)
    except Exception as e:
        msg: str = f"Upload failed for {zip_path.stem}: {e}"
        raise UploadFailedError(msg) from e
    finally:
        if not keep_zip:
            zip_path.unlink(missing_ok=True)

    logger.debug("Upload result: %s", result)
    return DeployedIntegration(identifier=remote_identifier, is_staging=is_staging, built_dir=built_dir)


def _find_integration_source(integration: str, *, src: Path | None, custom: bool) -> Path:
    try:
        return utils.get_integration_path(integration, src=src, custom=custom)
    except typer.Exit as e:
        msg: str = f"Could not find the source folder of integration '{integration}' in the local repository."
        raise IntegrationNotFoundError(msg) from e


def _read_integration_identifier(source_path: Path) -> str:
    try:
        return utils.get_integration_identifier(source_path)
    except typer.Exit as e:
        msg: str = f"Could not read the integration identifier from {source_path.name}/definition.yaml."
        raise BuildFailedError(msg) from e


def _build_integration(integration: str, *, src: Path | None, custom: bool) -> None:
    try:
        utils.build_integration(integration, src=src, custom=custom)
    except (typer.Exit, typer.BadParameter) as e:
        msg: str = f"Build failed for integration '{integration}'. See the build log above for details."
        raise BuildFailedError(msg) from e


def _bump_and_zip(identifier: str, source_path: Path, *, src: Path | None, custom: bool) -> tuple[Path, Path]:
    try:
        built_dir: Path = utils.find_built_integration_dir(identifier, src=src, custom=custom)
        minor_version_bump(built_dir, source_path, identifier)
        zip_path: Path = utils.zip_integration_dir(built_dir, custom=(bool(src) or custom))
    except typer.Exit as e:
        msg: str = f"Could not package the built integration '{identifier}'. See the log above for details."
        raise BuildFailedError(msg) from e

    return built_dir, zip_path


@dataclasses.dataclass(frozen=True, slots=True)
class _RuntimeConfigSnapshot:
    """The persisted runtime settings that `mp build integration` overwrites."""

    quiet: bool | None
    verbose: bool | None
    custom_src: Path | None
    custom_dst: Path | None

    @classmethod
    def capture(cls) -> _RuntimeConfigSnapshot:
        return cls(
            quiet=_read_optional_flag(mp.core.config.is_quiet),
            verbose=_read_optional_flag(mp.core.config.is_verbose),
            custom_src=mp.core.config.get_custom_src(),
            custom_dst=mp.core.config.get_custom_dst(),
        )

    def restore(self) -> None:
        if self.quiet is not None:
            mp.core.config.set_is_quiet(value=self.quiet)
        if self.verbose is not None:
            mp.core.config.set_is_verbose(value=self.verbose)

        if self.custom_src is None:
            mp.core.config.clear_custom_src()
        else:
            mp.core.config.set_custom_src(self.custom_src)

        if self.custom_dst is None:
            mp.core.config.clear_custom_dst()
        else:
            mp.core.config.set_custom_dst(self.custom_dst)


def _read_optional_flag(reader: Callable[[], bool]) -> bool | None:
    try:
        return reader()
    except ValueError:
        return None


@push_app.command(name="custom-integration-repository")
@track_command
def push_custom_integration_repository() -> None:
    """Build, zip, and upload the entire custom integration repository."""
    utils.build_integrations_custom_repository()
    zipped_paths: list[Path] = utils.zip_integration_custom_repository()
    _push_custom_integrations(zipped_paths)


def _push_custom_integrations(zipped_paths: list[Path]) -> None:
    config: SingleJson = load_dev_env_config()
    backend_api: DevEnvClient = get_backend_api(config)
    results: list[str] = []

    for zip_path in zipped_paths:
        try:
            details: SingleJson = backend_api.get_integration_details(zip_path)
            backend_api.upload_integration(zip_path, details["identifier"])
            logger.info("Successfully pushed: %s", zip_path.name)

        except Exception as e:  # ruff:ignore[blind-except]
            results.append(f"{zip_path.name}: {e}")

        finally:
            zip_path.unlink()

    if results:
        logger.error("\nUpload errors detected:")
        for error in results:
            logger.error("  - %s", error)
        raise typer.Exit(1)
