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
from pathlib import Path  # ruff:ignore[typing-only-standard-library-import]
from typing import TYPE_CHECKING, Annotated

import typer

from mp.dev_env.internal_integrations import (
    extract_integration_identifier_from_zip,
    format_internal_integration_error,
    is_internal_integration_metadata,
    is_internal_integration_source,
    is_internal_integration_zip,
    raise_internal_integration_error,
)
from mp.dev_env.sub_commands.push import push_app
from mp.dev_env.utils import get_backend_api, load_dev_env_config
from mp.telemetry import track_command

from . import utils
from .minor_version_bump import minor_version_bump

logger: logging.Logger = logging.getLogger(__name__)


if TYPE_CHECKING:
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
        typer.Option("--staging", help="Push integration in to staging mode."),
    ] = False,
    custom: Annotated[
        bool,
        typer.Option(help="Push integration from the custom repository."),
    ] = False,
    keep_zip: Annotated[
        bool,
        typer.Option("--keep-zip", help="Keep the integration zip file after pulling."),
    ] = False,
) -> None:
    """Build and push an integration to the dev environment.

    Args:
        integration: The integration to build and push.
        src: Source folder, where the content will be pushed from.
        is_staging: Add this option to push integration in to staging mode.
        custom: Add this option to push integration from the custom repository.
        keep_zip: Keep the integration zip file after pulling.

    Raises:
        typer.Exit: If the upload fails.

    """
    source_path: Path = utils.get_integration_path(integration, src=src, custom=custom)
    if is_internal_integration_source(source_path):
        raise_internal_integration_error(integration, operation="push")

    utils.build_integration(integration, src=src, custom=custom)

    zip_path: Path = _zip_integration(integration, src=src, custom=custom)
    logger.info("Zipped built integration at %s", zip_path)

    try:
        result: SingleJson = _push_zip_to_soar(zip_path, is_staging=is_staging)
        logger.info("Upload result: %s", result)
        logger.info("✅ Integration pushed successfully.")

    except typer.Exit:
        raise

    except Exception as e:
        logger.exception("Upload failed for %s", zip_path.stem)
        raise typer.Exit(1) from e

    finally:
        if not keep_zip and zip_path.exists():
            zip_path.unlink()


def _zip_integration(integration: str, src: Path | None = None, *, custom: bool) -> Path:
    source_path: Path = utils.get_integration_path(integration, src=src, custom=custom)
    identifier: str = utils.get_integration_identifier(source_path)
    built_dir: Path = utils.find_built_integration_dir(identifier, src=src, custom=custom)
    minor_version_bump(built_dir, source_path, identifier)
    zip_path: Path = utils.zip_integration_dir(built_dir, custom=(bool(src) or custom))
    return zip_path


def _push_zip_to_soar(zip_path: Path, *, is_staging: bool) -> SingleJson:
    zip_identifier: str | None = extract_integration_identifier_from_zip(zip_path)
    if is_internal_integration_zip(zip_path):
        raise_internal_integration_error(zip_identifier or zip_path.stem, operation="push")

    config: SingleJson = load_dev_env_config()
    backend_api: DevEnvClient = get_backend_api(config)
    internal_ids: frozenset[str] = backend_api.get_internal_integration_identifiers()
    details, blocked_id = _resolve_upload_details_if_allowed(
        backend_api,
        zip_path,
        internal_ids,
        is_staging=is_staging,
    )
    if blocked_id is not None or details is None:
        raise_internal_integration_error(blocked_id or zip_identifier or zip_path.stem, operation="push")

    result: SingleJson = backend_api.upload_integration(
        zip_path,
        details["identifier"],
        is_staging=is_staging,
    )
    return result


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
    internal_ids: frozenset[str] = backend_api.get_internal_integration_identifiers()
    results: list[str] = []

    for zip_path in zipped_paths:
        try:
            error: str | None = _upload_custom_integration_zip(backend_api, zip_path, internal_ids)
            if error is not None:
                results.append(error)

        except Exception as e:  # ruff:ignore[blind-except]
            results.append(f"{zip_path.name}: {e}")

        finally:
            if zip_path.exists():
                zip_path.unlink()

    if results:
        logger.error("\nUpload errors detected:")
        for error in results:
            logger.error("  - %s", error)
        raise typer.Exit(1)


def _upload_custom_integration_zip(
    backend_api: DevEnvClient,
    zip_path: Path,
    internal_ids: frozenset[str],
) -> str | None:
    details, blocked_id = _resolve_upload_details_if_allowed(backend_api, zip_path, internal_ids)
    if blocked_id is not None or details is None:
        return f"{zip_path.name}: {format_internal_integration_error(blocked_id or zip_path.stem, operation='push')}"

    backend_api.upload_integration(zip_path, details["identifier"])
    logger.info("Successfully pushed: %s", zip_path.name)
    return None


def _resolve_upload_details_if_allowed(
    backend_api: DevEnvClient,
    zip_path: Path,
    internal_ids: frozenset[str],
    *,
    is_staging: bool = False,
) -> tuple[SingleJson | None, str | None]:
    zip_identifier: str | None = extract_integration_identifier_from_zip(zip_path)
    if is_internal_integration_zip(zip_path):
        return None, zip_identifier or zip_path.stem
    if zip_identifier and zip_identifier.strip().casefold() in internal_ids:
        return None, zip_identifier

    details: SingleJson = backend_api.get_integration_details(zip_path, is_staging=is_staging)
    resolved_id: str = str(details.get("identifier") or "")
    if resolved_id and resolved_id.strip().casefold() in internal_ids:
        return None, resolved_id
    if is_internal_integration_metadata(details):
        return None, resolved_id or zip_identifier or zip_path.stem

    return details, None
