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

"""Find the local integration that `mp push integration` deploys.

Local integrations are either non-built source folders (`pyproject.toml` +
`definition.yaml`) in the repository or under `--src`, or already-built
packages under `--src` (V1 or V2 folders, or `.zip` archives; see
`mp.dev_env.built_package`).

Names match case-insensitively on the folder name, `definition.yaml`
identifier, or display name first, then on an alphanumeric casefold, so
`virus_total`, `VirusTotal`, and `HTTP` (folder `http_integration`) all
resolve. Ambiguous matches fail and list the candidates.
"""

from __future__ import annotations

import dataclasses
import logging
import warnings
from pathlib import Path  # ruff:ignore[typing-only-standard-library-import]
from typing import TYPE_CHECKING, TypeVar

import typer
import yaml

import mp.core.config
import mp.core.constants
import mp.core.file_utils
from mp.core.utils import to_snake_case
from mp.dev_env import built_package
from mp.dev_env.errors import DevEnvError, IntegrationNotFoundError
from mp.dev_env.sub_commands.integration import utils as integration_utils

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence

__all__: list[str] = [
    "INTEGRATION_FOLDER_SUFFIX",
    "LocalIntegration",
    "alnum_casefold",
    "find_repo_integration_identifier",
    "match_names",
    "resolve_local_integration",
]

logger: logging.Logger = logging.getLogger(__name__)

INTEGRATION_FOLDER_SUFFIX: str = "_integration"
_YAML_LOADER: type[yaml.SafeLoader] = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

_T = TypeVar("_T")


@dataclasses.dataclass(frozen=True, slots=True)
class LocalIntegration:
    """A local integration: a non-built source folder, or an already-built package when `built` is set.

    For built packages, `path` is the folder or `.zip` on disk; stage it with
    `built_package.stage_built_package` before reading or uploading it.
    """

    path: Path
    identifier: str
    built: bool = False


@dataclasses.dataclass(frozen=True, slots=True)
class _BuiltCandidate:
    path: Path
    info: built_package.BuiltPackageInfo


def alnum_casefold(text: str) -> str:
    """Reduce a name to its lower-case letters and digits (`Scan IP` -> `scanip`).

    Args:
        text: The name.

    Returns:
        The folded name.

    """
    return "".join(char for char in text.casefold() if char.isalnum())


def match_names(query: str, candidates: Sequence[_T], keys: Callable[[_T], Sequence[str]]) -> list[_T]:
    """Return the candidates whose keys match `query`, preferring exact casefold matches.

    Args:
        query: The user-supplied name.
        candidates: The objects to search.
        keys: Returns the names of a candidate.

    Returns:
        The exact casefold matches if any, else the alphanumeric casefold matches.

    """
    folded: str = query.strip().casefold()
    exact: list[_T] = [c for c in candidates if any(k.casefold() == folded for k in keys(c) if k)]
    if exact:
        return exact
    loose: str = alnum_casefold(query)
    return [c for c in candidates if loose and any(alnum_casefold(k) == loose for k in keys(c) if k)]


def resolve_local_integration(
    integration: str, *, src: Path | None, custom: bool, built: bool = False
) -> LocalIntegration:
    """Find a local integration: a non-built source folder or (under `--src`) an already-built package.

    Without `--src`, only non-built source folders in the standard repository
    tiers (or only the custom tier with `custom`) are searched; `--built`
    requires `--src`.
    With `--src`, only `--src` is searched, never the repository: when
    `built=True`, only already-built folders and `.zip` packages in `--src`
    are matched; otherwise non-built folders directly under `--src` are
    matched first, then already-built folders and `.zip` packages.

    Args:
        integration: The folder name (`virus_total`), identifier (`VirusTotal`),
            or display name of the integration.
        src: Optional custom source folder, built folder, or `.zip` package.
        custom: Whether to search the custom repository.
        built: Whether to use an already-built package from `--src` and skip `mp build`.

    Returns:
        The integration path, identifier, and whether it is already built.

    Raises:
        ValueError: If `built` is True when `src` is None.
        IntegrationNotFoundError: If nothing, or more than one candidate, matches.

    """
    if built:
        if src is None:
            msg: str = "--built requires --src <path>."
            raise ValueError(msg)
        return _resolve_built_from_src(integration, src)
    if src is not None:
        return _resolve_from_src(integration, src)

    local: LocalIntegration | None = _find_non_built_integration(integration, custom=custom)
    if local is not None:
        return local

    repository: str = "custom repository" if custom else "local repository"
    msg = f"Integration '{integration}' was not found in the {repository}."
    raise IntegrationNotFoundError(msg)


def find_repo_integration_identifier(integration: str) -> str | None:
    """Look up the `definition.yaml` identifier of a repository integration, never failing.

    Used as an optional alias hint (for example `socradar_xti` -> `SOCRadar`)
    by commands that work without a local checkout. Nothing is created on
    disk: a missing or unconfigured repository simply returns None.

    Args:
        integration: The folder name, identifier, or display name.

    Returns:
        The identifier, or None when there is no repository, no match, or more than one match.

    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            integrations_root: Path = (
                mp.core.config.get_marketplace_path()
                / mp.core.constants.CONTENT_DIR_NAME
                / mp.core.constants.INTEGRATIONS_DIR_NAME
            )
        if not integrations_root.is_dir():
            return None
        local: LocalIntegration | None = _find_non_built_integration(
            integration, custom=False
        ) or _find_non_built_integration(integration, custom=True)
    except (DevEnvError, OSError, ValueError, typer.Exit) as e:
        logger.debug("No local alias for '%s': %s", integration, e, extra={"markup": False})
        return None
    return None if local is None else local.identifier


def _resolve_from_src(integration: str, src: Path) -> LocalIntegration:
    """Resolve strictly inside `--src`, never falling back to the repository.

    Args:
        integration: The user-supplied integration name.
        src: A built folder, a `.zip` package, or a parent folder.

    Returns:
        The integration found in `--src`.

    Raises:
        IntegrationNotFoundError: If `--src` holds no (or more than one) match.

    """
    if built_package.is_built_package(src):
        return _explicit_built_package(integration, src)
    if not src.is_dir():
        msg: str = f"--src {src} is not a folder, an already-built package folder, or a .zip package."
        raise IntegrationNotFoundError(msg)
    if _is_non_built_folder(src):
        msg = (
            f"--src {src} is an integration source folder; pass its parent folder ({src.parent}) "
            "so the integration can be built from it."
        )
        raise IntegrationNotFoundError(msg)

    local: LocalIntegration | None = _find_non_built_in_folder(integration, src)
    if local is not None:
        return local
    found: LocalIntegration | None = _find_built_in_roots(integration, [src])
    if found is not None:
        _log_built_choice(found, integration)
        return found
    msg = (
        f"Integration '{integration}' was not found in --src {src} (searched non-built integration "
        "folders, already-built folders, and .zip packages directly under it)."
    )
    raise IntegrationNotFoundError(msg)


def _find_non_built_in_folder(integration: str, parent: Path) -> LocalIntegration | None:
    """Match the non-built integration folders directly under `parent`.

    Folder names (and their snake_case form) win; then the `definition.yaml`
    identifier, the folder name, and the folder name without `_integration`
    are matched like `_find_non_built_integration`. The match sits directly
    under `parent`, so `get_integration_path(match.name, src=parent)` returns
    the same folder.

    Args:
        integration: The user-supplied integration name.
        parent: The `--src` parent folder.

    Returns:
        The non-built integration, or None when no folder matches. More than
        one match raises `IntegrationNotFoundError`.

    """
    folders: list[Path] = [child for child in sorted(parent.iterdir()) if _is_non_built_folder(child)]
    by_name: dict[str, Path] = {folder.name: folder for folder in folders}
    for name in dict.fromkeys((integration, to_snake_case(integration))):
        if name in by_name:
            return _local_integration(by_name[name], integration)
    return _single_non_built_match(integration, folders)


def _is_non_built_folder(path: Path) -> bool:
    return (path / mp.core.constants.PROJECT_FILE).is_file() and (path / mp.core.constants.DEFINITION_FILE).is_file()


def _log_built_choice(found: LocalIntegration, integration: str) -> None:
    logger.info(
        "Using the already-built package %s for '%s' (mp build skipped).",
        found.path,
        integration,
        extra={"markup": False},
    )


def _find_non_built_integration(integration: str, *, custom: bool) -> LocalIntegration | None:
    """Find a non-built integration in one repository tier by folder name, identifier, or display name.

    With `custom`, only the custom tier (`content/response_integrations/custom/`)
    is searched; otherwise only the standard tiers, in the order
    `get_integration_path` searches them. The folder name and its snake_case
    form are tried first; then every folder is matched on its
    `definition.yaml` identifier and display name, its folder name, and its
    folder name without an `_integration` suffix, so `VirusTotal`,
    `AWSCloudTrail`, `URLVoid`, and `HTTP` (folder `http_integration`) all
    resolve. The returned folder name can be passed back to
    `get_integration_path` and `mp build`.

    Args:
        integration: The folder name (`virus_total`), identifier (`VirusTotal`), or display name.
        custom: Whether to search the custom tier instead of the standard tiers.

    Returns:
        The integration folder and identifier, or None when no folder matches.

    """
    folders: list[Path] = _local_integration_folders(custom=custom)
    by_name: dict[str, Path] = {folder.name: folder for folder in folders}
    for name in dict.fromkeys((integration, to_snake_case(integration))):
        if name in by_name and not built_package.is_built_package(by_name[name]):
            return _local_integration(by_name[name], integration)
    return _single_non_built_match(integration, folders)


def _single_non_built_match(integration: str, folders: Iterable[Path]) -> LocalIntegration | None:
    """Match non-built folders on their identifier, display name, folder name, and folder name without `_integration`.

    Args:
        integration: The user-supplied integration name.
        folders: The non-built integration folders.

    Returns:
        The single match, or None when no folder matches.

    Raises:
        IntegrationNotFoundError: If more than one folder matches.

    """
    candidates: list[tuple[Path, tuple[str, str]]] = [(folder, _read_definition_names(folder)) for folder in folders]
    matches: list[tuple[Path, tuple[str, str]]] = match_names(
        integration,
        candidates,
        lambda c: (*c[1], c[0].name, c[0].name.removesuffix(INTEGRATION_FOLDER_SUFFIX)),
    )
    if len(matches) == 1:
        return _local_integration(matches[0][0], integration)
    if matches:
        names: str = ", ".join(sorted(repr(folder.name) for folder, _ in matches))
        msg: str = f"'{integration}' matches more than one local integration: {names}. Use the folder name."
        raise IntegrationNotFoundError(msg)
    return None


def _resolve_built_from_src(integration: str, src: Path) -> LocalIntegration:
    if built_package.is_built_package(src) or src.is_file():
        return _explicit_built_package(integration, src)
    if not src.is_dir():
        msg: str = f"--src {src} is not a folder, an already-built package folder, or a .zip package."
        raise IntegrationNotFoundError(msg)
    found: LocalIntegration | None = _find_built_in_roots(integration, [src])
    if found is not None:
        return found
    msg = (
        f"No already-built package was found for '{integration}' in --src {src}. Pass the built folder or .zip "
        "with --src, or omit --built to build from source."
    )
    raise IntegrationNotFoundError(msg)


def _explicit_built_package(integration: str, package: Path) -> LocalIntegration:
    """Use the built folder or `.zip` passed with `--src`, after checking it is the named integration.

    Args:
        integration: The user-supplied integration name.
        package: The built folder or `.zip` package.

    Returns:
        The built integration.

    Raises:
        IntegrationNotFoundError: If the package holds a different integration.

    """
    info: built_package.BuiltPackageInfo = built_package.inspect_built_package(package)
    candidate: _BuiltCandidate = _BuiltCandidate(package, info)
    if not match_names(integration, [candidate], _built_keys):
        msg: str = (
            f"The built package {package.name} contains integration '{info.identifier}' "
            f"(display name '{info.display_name}'), not '{integration}'. Pass '{info.identifier}' instead."
        )
        raise IntegrationNotFoundError(msg)
    return LocalIntegration(path=package, identifier=info.identifier, built=True)


def _find_built_in_roots(integration: str, roots: Iterable[Path]) -> LocalIntegration | None:
    """Match built folders and `.zip` files directly under each root, first matching root wins.

    Packages that cannot be read are skipped with a debug log, so one broken
    archive never hides the others.

    Args:
        integration: The user-supplied integration name.
        roots: Folders to search, highest precedence first.

    Returns:
        The built integration, or None when no root has a match.

    Raises:
        IntegrationNotFoundError: If more than one package in the same root matches.

    """
    seen: set[Path] = set()
    for root in roots:
        candidates: list[_BuiltCandidate] = []
        for child in _built_children(root):
            if child.resolve() in seen:
                continue
            seen.add(child.resolve())
            try:
                candidates.append(_BuiltCandidate(child, built_package.inspect_built_package(child)))
            except DevEnvError as e:
                logger.debug("Skipping unreadable built package %s: %s", child, e.message, extra={"markup": False})
        matches: list[_BuiltCandidate] = match_names(integration, candidates, _built_keys)
        if len(matches) == 1:
            return LocalIntegration(path=matches[0].path, identifier=matches[0].info.identifier, built=True)
        if matches:
            names: str = ", ".join(sorted(repr(m.path.name) for m in matches))
            msg: str = (
                f"'{integration}' matches more than one already-built package in {root}: {names}. "
                "Pass the package with --src."
            )
            raise IntegrationNotFoundError(msg)
    return None


def _built_children(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    return [child for child in sorted(root.iterdir()) if built_package.is_built_package(child)]


def _built_keys(candidate: _BuiltCandidate) -> tuple[str, ...]:
    name: str = candidate.path.stem if candidate.path.is_file() else candidate.path.name
    return (
        candidate.info.identifier,
        candidate.info.display_name,
        name,
        name.removesuffix(INTEGRATION_FOLDER_SUFFIX),
    )


def _standard_roots(integrations_root: Path) -> list[Path]:
    # The non-custom integration roots, in the order `get_integration_path` searches them.
    roots: list[Path] = []
    for repo, folders in mp.core.constants.INTEGRATIONS_DIRS_NAMES_DICT.items():
        if repo != mp.core.constants.THIRD_PARTY_REPO_NAME:
            roots.append(integrations_root / repo)
            continue
        roots.extend(
            integrations_root / folder
            if folder == mp.core.constants.POWERUPS_DIR_NAME
            else integrations_root / repo / folder
            for folder in folders
        )
    return roots


def _local_integration(path: Path, integration: str) -> LocalIntegration:
    try:
        identifier: str = integration_utils.get_integration_identifier(path)
    except typer.Exit as e:
        msg: str = f"Could not read the identifier of integration '{integration}' from definition.yaml."
        raise IntegrationNotFoundError(msg) from e
    return LocalIntegration(path=path, identifier=identifier)


def _local_integration_folders(*, custom: bool) -> list[Path]:
    """List the integration folders of one repository tier.

    Standard tiers are listed in the order `get_integration_path` searches
    them, and a folder name that appears in more than one tier is listed
    once, from the first tier, so it maps back to the same folder.

    Args:
        custom: Whether to list the custom tier instead of the standard tiers.

    Returns:
        The non-built integration folders (those with a `definition.yaml`).

    """
    integrations_root: Path = mp.core.file_utils.create_or_get_integrations_dir()
    roots: list[Path] = (
        [integrations_root / mp.core.constants.CUSTOM_REPO_NAME] if custom else _standard_roots(integrations_root)
    )

    found: dict[str, Path] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for folder in sorted(root.iterdir()):
            if folder.name not in found and (folder / mp.core.constants.DEFINITION_FILE).is_file():
                found[folder.name] = folder
    return list(found.values())


def _read_definition_names(folder: Path) -> tuple[str, str]:
    """Read the identifier and display name from a `definition.yaml`, leniently.

    Args:
        folder: The non-built integration folder.

    Returns:
        The identifier and display name, each empty when missing or unreadable.

    """
    try:
        text: str = (folder / mp.core.constants.DEFINITION_FILE).read_text(encoding="utf-8")
        data: object = yaml.load(text, Loader=_YAML_LOADER)  # ruff:ignore[unsafe-yaml-load]
    except (OSError, yaml.YAMLError):
        return "", ""
    if not isinstance(data, dict):
        return "", ""
    return str(data.get("identifier") or ""), str(data.get("name") or "")
