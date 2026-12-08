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

"""Stage, normalize, and upload already-built ("after-build") integration packages.

Three package formats are accepted:

- SOAR package V1: a built folder with `Integration-<Id>.def`,
  `ActionsDefinitions/*.actiondef`, and `ActionsScripts/*.py` (the `mp build`
  output, SOAR GitSync, and the Legacy `ExportPackage` layout).
- Chronicle package V2: an IDE export with `metadata.json` (`ExportVersion: 2`)
  and/or a top-level integration `.json`, plus `Actions/<name>.json` and
  `Actions/<name>.py`.
- A `.zip` archive of either, at the archive root or inside one top-level folder.

Both platforms import V1 packages, while the Legacy `ide/ImportPackage` rejects
V2, so V2 exports are normalized to V1 before anything is read or uploaded.
The user's files are never modified: packages are copied, extracted, normalized,
and zipped inside temporary directories that are always removed.
"""

from __future__ import annotations

import contextlib
import dataclasses
import fnmatch
import json
import logging
import math
import re
import shutil
import stat
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import TYPE_CHECKING, Any, Protocol

import mp.core.constants
from mp.core.data_models.integrations.action.parameter import ActionParamType
from mp.dev_env.errors import BuildFailedError, IntegrationNotFoundError, UploadFailedError
from mp.dev_env.models import DeployedIntegration
from mp.dev_env.param_types import from_legacy_param_type

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Iterable, Sequence

    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient

__all__: list[str] = [
    "PACKAGE_V1",
    "PACKAGE_V2",
    "BuiltPackageInfo",
    "built_dir_format",
    "deploy_built_integration",
    "inspect_built_package",
    "is_built_package",
    "prepare_upload_zip",
    "read_built_identity",
    "stage_built_package",
]

logger: logging.Logger = logging.getLogger(__name__)

PACKAGE_V1: str = "v1"
PACKAGE_V2: str = "v2"
ZIP_SUFFIX: str = ".zip"
JSON_SUFFIX: str = ".json"
PYTHON_SUFFIX: str = ".py"
HTML_SUFFIX: str = ".html"
INTEGRATION_PREFIX: str = "Integration-"
INTEGRATION_DEF_GLOB: str = "Integration-*.def"
INTEGRATION_JSON_GLOB: str = "Integration-*.json"
METADATA_FILE: str = "metadata.json"
EXPORT_VERSION_V2: int = 2
NON_DEFINITION_JSON_FILES: frozenset[str] = frozenset({METADATA_FILE, "rn.json", "marketplace.json"})
IGNORED_ARCHIVE_ENTRIES: frozenset[str] = frozenset({"__MACOSX", ".DS_Store"})
RESOURCE_NAME_PREFIX: str = "projects/"
DEFAULT_CREATOR: str = "admin"
DEFAULT_SCRIPT_RESULT_NAME: str = "is_success"
DEFAULT_VERSION: float = 1.0
DEFAULT_JOB_INTERVAL_SECONDS: int = 3600
SIMULATION_DATA_DEFAULT: str = '{"Entities": []}'
V2_ACTIONS_DIR: str = "Actions"
V2_CONNECTORS_DIR: str = "Connectors"
V2_JOBS_DIR: str = "Jobs"
V2_WIDGETS_DIR: str = "Widgets"
STAGED_PACKAGE_NAME: str = "package"
UPLOAD_ZIP_INFIX: str = ".upload"
MAX_KEEP_ZIP_CANDIDATES: int = 100
MAX_DEFINITION_BYTES: int = 10 * 1024 * 1024
MAX_ARCHIVE_ENTRIES: int = 5000
MAX_ARCHIVE_UNCOMPRESSED_BYTES: int = 256 * 1024 * 1024
EXTRACT_CHUNK_BYTES: int = 64 * 1024
_V2_DEFINITION_MARKERS: frozenset[str] = frozenset({
    "Identifier",
    "identifier",
    "Parameters",
    "parameters",
    "DisplayName",
    "displayName",
    "PythonVersion",
    "pythonVersion",
})
# Package identifiers become file names (`Integration-<Identifier>.def`), so path separators,
# `..`, and control characters are rejected.
SAFE_IDENTIFIER: re.Pattern[str] = re.compile(r"[A-Za-z0-9_.\- ]+")

# Platform Python version codes: None is 0, 2.7 is 1, 3.7 is 2, and 3.11 is 3.
PYTHON_VERSION_DEFAULT: int = 3
PYTHON_VERSION_CODES: frozenset[int] = frozenset({0, 1, 2, 3})
_PYTHON_VERSIONS: dict[str, int] = {"none": 0, "v27": 1, "27": 1, "v37": 2, "37": 2, "v311": 3, "311": 3}

# Parameter type names for integration, connector, and job definitions across V1, V2, and mp
# schemas, folded to lower-case letters and digits. Codes 0 to 13 are shared; code 14 is
# `NumericalValues` on connector and job parameters.
SCRIPT_PARAM_TYPE_STRING: int = 2
_SCRIPT_PARAM_TYPES: dict[str, int] = {
    "boolean": 0,
    "int": 1,
    "integer": 1,
    "string": SCRIPT_PARAM_TYPE_STRING,
    "password": 3,
    "ip": 4,
    "iporhost": 5,
    "url": 6,
    "domain": 7,
    "email": 8,
    "values": 9,
    "valueslist": 9,
    "valuesassemicolonseperatedstring": 10,
    "valuesassemicolonseparatedstring": 10,
    "valuesassemicolonseparated": 10,
    "multivaluesselection": 11,
    "multivalueselection": 11,
    "script": 12,
    "filterlist": 13,
    "numericalvalues": 14,
}
# Connector rule types and parameter modes in V1/V2 definitions.
_CONNECTOR_RULE_TYPES: dict[str, int] = {"allowlist": 0, "blocklist": 1}
_PARAM_MODES: dict[str, int] = {"regular": 0, "connectivity": 1, "script": 2}
_ARCHIVE_ERRORS: tuple[type[Exception], ...] = (RuntimeError, OSError, EOFError, zlib.error, UnicodeDecodeError)


@dataclasses.dataclass(frozen=True, slots=True)
class BuiltPackageInfo:
    """The identity of an already-built integration package."""

    identifier: str
    display_name: str


class _ItemNormalizer(Protocol):
    def __call__(
        self, raw: SingleJson, identifier: str, stem: str, /, *, default_custom: bool = True
    ) -> SingleJson: ...


@dataclasses.dataclass(frozen=True, slots=True)
class _ItemFolder:
    """How one V2 item folder maps onto its V1 definition and script folders."""

    v2_dir: str
    def_dir: str
    script_dir: str
    def_suffix: str
    script_suffix: str
    normalizer: _ItemNormalizer


@dataclasses.dataclass(frozen=True, slots=True)
class _TopLevel:
    """The top-level file names of a package root, on disk or inside a `.zip`."""

    files: tuple[str, ...]
    has_v2_action_files: bool


def is_built_package(path: Path) -> bool:
    """Tell whether a path looks like an already-built package (a V1 or V2 folder, or a `.zip`).

    Args:
        path: A file or folder.

    Returns:
        True for `.zip` files and for V1 or V2 package folders.

    """
    if path.is_file():
        return path.suffix.casefold() == ZIP_SUFFIX
    return built_dir_format(path) is not None


def built_dir_format(path: Path) -> str | None:
    """Detect the package format of a folder.

    Args:
        path: The folder.

    Returns:
        `PACKAGE_V1`, `PACKAGE_V2`, or None for non-built source folders,
        unreadable folders, and anything else.

    """
    try:
        if not path.is_dir():
            return None
        return _package_format(_dir_top_level(path), lambda: _dir_export_version(path / METADATA_FILE))
    except OSError:
        return None


def inspect_built_package(path: Path) -> BuiltPackageInfo:
    """Read the identifier and display name of a built folder or `.zip` without modifying it.

    A `.zip` is inspected in memory: only its integration definition is read,
    and nothing is extracted.

    Args:
        path: A V1 or V2 package folder, or a `.zip` of one.

    Returns:
        The package identity.

    Raises:
        IntegrationNotFoundError: If the path is not a built package.

    """
    if path.is_file():
        return _inspect_zip(path)

    with _as_build_failure(path.name):
        package_format: str | None = built_dir_format(path)
        if package_format == PACKAGE_V1:
            return read_built_identity(path)
        if package_format == PACKAGE_V2:
            definition: Path = _v2_definition_file_or_raise(path, path.name)
            return _v2_identity(_read_json_object(definition), definition.stem, path.name)
    raise IntegrationNotFoundError(_not_built_message(path))


def read_built_identity(v1_dir: Path) -> BuiltPackageInfo:
    """Read the identity of a V1 package from its `Integration-*.def` file.

    The `.def` file is found by pattern, since the folder name may differ from
    the integration identifier.

    Args:
        v1_dir: The V1 package folder.

    Returns:
        The identifier (falling back to the file name) and the display name.

    """
    return _read_v1_identity(v1_dir, v1_dir.name)


@contextlib.contextmanager
def stage_built_package(path: Path) -> Generator[Path]:
    """Copy (or extract) a built package into a temporary V1 folder, normalizing V2 exports.

    Args:
        path: A V1 or V2 package folder, or a `.zip` of one.

    Yields:
        The temporary V1 package folder; it is deleted when the context exits.
        An unreadable, unsafe, or unknown package, or an action script that is
        not valid UTF-8, raises `BuildFailedError` or `IntegrationNotFoundError`
        before anything is yielded.

    """
    with tempfile.TemporaryDirectory(prefix="mp_built_") as temp_dir:
        work: Path = Path(temp_dir)
        staged: Path = work / STAGED_PACKAGE_NAME
        with _as_build_failure(path.name):
            _stage_into(path, work, staged)
        yield staged


def prepare_upload_zip(v1_dir: Path, work_dir: Path, *, custom: bool) -> Path:
    """Copy a V1 package into `work_dir`, optionally mark it custom, and zip it there.

    The copy and the archive always use fixed names inside `work_dir`, never
    the package identifier, so nothing can be written outside it.

    Args:
        v1_dir: The staged V1 package folder.
        work_dir: A temporary folder that receives the copy and the `.zip`.
        custom: Whether to set `IsCustom` on the integration and its items.

    Returns:
        The `.zip` path, inside `work_dir`.

    """
    package: Path = work_dir / STAGED_PACKAGE_NAME
    with _as_build_failure(v1_dir.name):
        shutil.copytree(v1_dir, package)
        if custom:
            _mark_custom(package)
        return Path(shutil.make_archive(str(package), "zip", package))


def deploy_built_integration(
    v1_dir: Path,
    *,
    client: DevEnvClient,
    is_staging: bool,
    custom: bool = False,
    keep_zip_dest: Path | None = None,
) -> DeployedIntegration:
    """Zip and upload a staged V1 package without running `mp build`.

    Args:
        v1_dir: The staged V1 package folder (see `stage_built_package`).
        client: An authenticated dev-env backend client.
        is_staging: Whether to upload into Staging instead of Production.
        custom: Whether to set `IsCustom` on the integration and its items.
        keep_zip_dest: Where to keep a copy of the uploaded `.zip`, or None to keep nothing.

    Returns:
        The deployed integration; `built_dir` is `v1_dir`.

    Raises:
        UploadFailedError: If the backend rejects the package.

    """
    identity: BuiltPackageInfo = read_built_identity(v1_dir)
    with tempfile.TemporaryDirectory(prefix="mp_upload_") as temp_dir:
        zip_path: Path = prepare_upload_zip(v1_dir, Path(temp_dir), custom=custom)
        logger.info(
            "Uploading the already-built package of %s (mp build skipped).",
            identity.identifier,
            extra={"markup": False},
        )
        try:
            details: SingleJson = client.get_integration_details(zip_path, is_staging=is_staging)
            remote_identifier: str = str(details.get("identifier") or identity.identifier)
            result: SingleJson = client.upload_integration(zip_path, remote_identifier, is_staging=is_staging)
        except Exception as e:
            msg: str = f"Upload failed for {identity.identifier}: {e}"
            raise UploadFailedError(msg) from e
        if keep_zip_dest is not None:
            try:
                _keep_zip(zip_path, keep_zip_dest)
            except (BuildFailedError, OSError) as e:
                logger.warning(
                    "Integration %s was uploaded, but could not keep the upload zip at %s: %s",
                    remote_identifier,
                    keep_zip_dest,
                    e,
                    extra={"markup": False},
                )

    logger.debug("Upload result: %s", result, extra={"markup": False})
    return DeployedIntegration(identifier=remote_identifier, is_staging=is_staging, built_dir=v1_dir)


def _keep_zip(zip_path: Path, dest: Path) -> Path:
    """Copy the uploaded `.zip` to `dest`, or to a fresh `<stem>.upload[.<n>].zip` name when `dest` exists.

    Existing files are never overwritten: every candidate name is created
    exclusively.

    Args:
        zip_path: The uploaded archive.
        dest: The preferred destination.

    Returns:
        The path the archive was written to.

    Raises:
        BuildFailedError: If no destination could be written.

    """
    stem: str = dest.name.removesuffix(ZIP_SUFFIX)
    candidates: list[Path] = [dest, dest.with_name(f"{stem}{UPLOAD_ZIP_INFIX}{ZIP_SUFFIX}")]
    candidates.extend(
        dest.with_name(f"{stem}{UPLOAD_ZIP_INFIX}.{n}{ZIP_SUFFIX}") for n in range(2, MAX_KEEP_ZIP_CANDIDATES + 1)
    )
    with _as_build_failure(dest.name):
        dest.parent.mkdir(parents=True, exist_ok=True)
        for candidate in candidates:
            try:
                with candidate.open("xb") as target, zip_path.open("rb") as source:
                    shutil.copyfileobj(source, target)
            except FileExistsError:
                continue
            logger.info("Kept the uploaded package at %s", candidate, extra={"markup": False})
            return candidate
    msg: str = f"Could not keep the uploaded package: {dest} and its .upload.<n>.zip alternatives already exist."
    raise BuildFailedError(msg)


def _check_action_scripts_are_utf8(root: Path, scripts_dir_name: str, label: str) -> None:
    """Fail before upload when an action script is not valid UTF-8.

    Args:
        root: The package root (V1 or V2 layout).
        scripts_dir_name: The action script folder: `ActionsScripts` (V1) or `Actions` (V2).
        label: The user's package name, for the error message.

    Raises:
        BuildFailedError: If an action `.py` file holds invalid UTF-8 bytes.

    """
    scripts_dir: Path = root / scripts_dir_name
    if not scripts_dir.is_dir():
        return
    for script in sorted(scripts_dir.glob(f"*{PYTHON_SUFFIX}")):
        try:
            script.read_bytes().decode("utf-8")
        except UnicodeDecodeError as e:
            msg: str = (
                f"Action script {scripts_dir_name}/{script.name} in {label} is not valid "
                f"UTF-8 ({e.reason} at byte {e.start}). Re-save it as UTF-8 and push again."
            )
            raise BuildFailedError(msg) from e


def _reject_symlinks(root: Path, label: str) -> None:
    """Refuse package folders that contain symlinks, like `.zip` packages with symlink entries.

    Args:
        root: The package folder.
        label: The user's package name, for the error message.

    Raises:
        BuildFailedError: If any file or folder under `root` is a symlink.

    """
    for entry in sorted(root.rglob("*")):
        if entry.is_symlink():
            msg: str = (
                f"Refusing to stage {label}: {entry.relative_to(root).as_posix()} is a symlink. "
                "Replace symlinks with the files they point to."
            )
            raise BuildFailedError(msg)


def _stage_into(path: Path, work: Path, staged: Path) -> None:
    if path.is_dir():
        _reject_symlinks(path, path.name)
    root: Path = _extract_package_zip(path, work / "extracted") if path.is_file() else path
    package_format: str | None = built_dir_format(root)
    if package_format == PACKAGE_V1:
        _read_v1_identity(root, path.name)
        _check_action_scripts_are_utf8(root, mp.core.constants.OUT_ACTION_SCRIPTS_DIR, path.name)
        shutil.copytree(root, staged)
    elif package_format == PACKAGE_V2:
        _check_action_scripts_are_utf8(root, V2_ACTIONS_DIR, path.name)
        _normalize_v2_to_v1(root, staged, path.name)
    else:
        raise IntegrationNotFoundError(_not_built_message(path))


def _not_built_message(path: Path) -> str:
    return (
        f"{path.name} is not an already-built integration package "
        "(expected Integration-*.def, a V2 export, or a .zip of either)."
    )


@contextlib.contextmanager
def _as_build_failure(label: str) -> Generator[None]:
    """Report archive, filesystem, and encoding failures as `BuildFailedError` naming `label`.

    Never wrap a `yield` of a caller's context manager with this: errors raised
    by the caller's own code would be reported as package failures.

    Args:
        label: The user's package name, for the error message.

    Yields:
        Nothing; the body runs inside the conversion.

    Raises:
        BuildFailedError: If the body raised an archive, filesystem, or encoding error.

    """
    try:
        yield
    except zipfile.BadZipFile as e:
        msg: str = f"{label} is not a valid .zip archive: {e}"
        raise BuildFailedError(msg) from e
    except _ARCHIVE_ERRORS as e:
        msg = f"Could not read the package {label}: {e}"
        raise BuildFailedError(msg) from e


def _package_format(top: _TopLevel, export_version: Callable[[], int | None]) -> str | None:
    # The same rules for folders and `.zip` archives; `export_version` reads `metadata.json` lazily.
    if mp.core.constants.PROJECT_FILE in top.files:
        return None
    if _integration_defs(top.files):
        return PACKAGE_V1
    if mp.core.constants.DEFINITION_FILE in top.files:
        return None
    return PACKAGE_V2 if _is_v2_export(top, export_version) else None


def _is_v2_export(top: _TopLevel, export_version: Callable[[], int | None]) -> bool:
    if METADATA_FILE in top.files and export_version() == EXPORT_VERSION_V2:
        return True
    if any(fnmatch.fnmatchcase(name, INTEGRATION_JSON_GLOB) for name in top.files):
        return True
    return top.has_v2_action_files and _v2_definition_name(top.files) is not None


def _dir_top_level(path: Path) -> _TopLevel:
    actions: Path = path / V2_ACTIONS_DIR
    return _TopLevel(
        files=tuple(sorted(child.name for child in path.iterdir() if child.is_file())),
        has_v2_action_files=actions.is_dir()
        and any(f.is_file() and f.suffix in {JSON_SUFFIX, PYTHON_SUFFIX} for f in actions.iterdir()),
    )


def _integration_defs(files: Iterable[str]) -> list[str]:
    return sorted(name for name in files if fnmatch.fnmatchcase(name, INTEGRATION_DEF_GLOB))


def _v2_definition_candidates(files: Iterable[str]) -> list[str]:
    candidates: list[str] = [
        name
        for name in sorted(files)
        if name.endswith(JSON_SUFFIX) and name.casefold() not in NON_DEFINITION_JSON_FILES
    ]
    preferred: list[str] = [name for name in candidates if name.startswith(INTEGRATION_PREFIX)]
    return preferred or candidates


def _v2_definition_name(files: Iterable[str]) -> str | None:
    ordered: list[str] = _v2_definition_candidates(files)
    return ordered[0] if ordered else None


def _select_v2_definition(
    candidates: Sequence[str],
    read_object: Callable[[str], SingleJson | None],
    label: str,
) -> tuple[str, SingleJson]:
    if not candidates:
        msg: str = f"The V2 export {label} has no top-level integration definition .json file."
        raise IntegrationNotFoundError(msg)
    if len(candidates) == 1:
        name: str = candidates[0]
        data: SingleJson | None = read_object(name)
        if data is None:
            msg = f"Could not read V2 integration definition {name} in {label}."
            raise BuildFailedError(msg)
        return name, data
    matched: list[tuple[str, SingleJson]] = []
    for name in candidates:
        obj: SingleJson | None = read_object(name)
        if obj is not None and any(key in obj for key in _V2_DEFINITION_MARKERS):
            matched.append((name, obj))
    if len(matched) == 1:
        return matched[0]
    names: str = ", ".join(name for name, _ in matched) if matched else ", ".join(candidates)
    msg = (
        f"The V2 export {label} has multiple top-level .json files and cannot tell which is the integration "
        f"definition: {names}."
    )
    raise BuildFailedError(msg)


def _dir_export_version(metadata: Path) -> int | None:
    try:
        return _parse_export_version(metadata.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError):
        return None


def _parse_export_version(text: str) -> int | None:
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    version: object = _first(data, "ExportVersion", "exportVersion")
    try:
        return int(str(version))
    except ValueError:
        return None


def _v2_definition_file_or_raise(path: Path, label: str) -> Path:
    candidates: list[str] = _v2_definition_candidates(child.name for child in path.iterdir() if child.is_file())

    def _read_optional(name: str) -> SingleJson | None:
        try:
            return _read_json_object(path / name)
        except BuildFailedError:
            if len(candidates) == 1:
                raise
            return None

    name, _ = _select_v2_definition(candidates, _read_optional, label)
    return path / name


def _read_v1_identity(v1_dir: Path, label: str) -> BuiltPackageInfo:
    definitions: list[str] = _integration_defs(child.name for child in v1_dir.iterdir() if child.is_file())
    if not definitions:
        msg: str = f"{label} has no Integration-*.def file."
        raise IntegrationNotFoundError(msg)
    if len(definitions) > 1:
        msg = f"{label} has more than one integration definition: {', '.join(definitions)}."
        raise BuildFailedError(msg)
    definition: Path = v1_dir / definitions[0]
    return _v1_identity(_read_json_object(definition), definition.stem, label)


def _v1_identity(data: SingleJson, stem: str, label: str) -> BuiltPackageInfo:
    identifier: str = _checked_identifier(_text(data.get("Identifier")) or stem.removeprefix(INTEGRATION_PREFIX), label)
    return BuiltPackageInfo(identifier=identifier, display_name=_text(data.get("DisplayName")) or identifier)


def _v2_identity(raw: SingleJson, stem: str, label: str) -> BuiltPackageInfo:
    identifier: str = _checked_identifier(
        _text(_first(raw, "Identifier", "identifier")) or stem.removeprefix(INTEGRATION_PREFIX), label
    )
    name: str = _text(_first(raw, "Name", "name"))
    display_name: str = (
        _text(_first(raw, "DisplayName", "displayName"))
        or (name if not name.startswith(RESOURCE_NAME_PREFIX) else "")
        or identifier
    )
    return BuiltPackageInfo(identifier=identifier, display_name=display_name)


def _checked_identifier(identifier: str, label: str) -> str:
    """Reject identifiers that could escape a folder once used in a file name.

    Args:
        identifier: The package `Identifier`.
        label: The user's package name, for the error message.

    Returns:
        The identifier, unchanged.

    Raises:
        BuildFailedError: If the identifier is empty, has a path separator, `..`,
            a leading or trailing dot, or a character outside letters, digits,
            spaces, `_`, `-`, and `.`.

    """
    unsafe: bool = (
        SAFE_IDENTIFIER.fullmatch(identifier) is None
        or identifier.startswith(".")
        or identifier.endswith(".")
        or ".." in identifier
    )
    if unsafe:
        msg: str = (
            f"{label} has an unsafe integration Identifier {identifier!r}: use only letters, digits, "
            "spaces, '_', '-', and '.', with no '..' and no leading or trailing dot."
        )
        raise BuildFailedError(msg)
    return identifier


def _inspect_zip(zip_path: Path) -> BuiltPackageInfo:
    """Read the identity of a `.zip` package in memory, extracting nothing.

    Every entry is checked for ZipSlip first; only the integration definition
    (and `metadata.json`) are read, each capped at `MAX_DEFINITION_BYTES`.

    Args:
        zip_path: The archive.

    Returns:
        The package identity.

    Raises:
        IntegrationNotFoundError: If the archive does not hold one built package.
        BuildFailedError: If the archive is invalid, encrypted, or unsafe.

    """
    with _as_build_failure(zip_path.name), zipfile.ZipFile(zip_path) as archive:
        members: list[zipfile.ZipInfo] = archive.infolist()
        for member in members:
            _check_archive_member(member, None, zip_path)
        files: dict[str, zipfile.ZipInfo] = _zip_package_files(members)
        top: _TopLevel = _TopLevel(
            files=tuple(sorted(name for name in files if "/" not in name)),
            has_v2_action_files=any(_is_v2_action_entry(name) for name in files),
        )

        def export_version() -> int | None:
            try:
                return _parse_export_version(_read_zip_text(archive, files[METADATA_FILE], zip_path))
            except BuildFailedError:
                return None

        package_format: str | None = _package_format(top, export_version)
        if package_format == PACKAGE_V1:
            definitions: list[str] = _integration_defs(top.files)
            if len(definitions) > 1:
                msg: str = f"{zip_path.name} has more than one integration definition: {', '.join(definitions)}."
                raise BuildFailedError(msg)
            data: SingleJson = _parse_json_object(
                _read_zip_text(archive, files[definitions[0]], zip_path), definitions[0]
            )
            return _v1_identity(data, PurePosixPath(definitions[0]).stem, zip_path.name)
        if package_format == PACKAGE_V2:
            candidates: list[str] = _v2_definition_candidates(top.files)

            def _read_zip_optional(name: str) -> SingleJson | None:
                try:
                    return _parse_json_object(_read_zip_text(archive, files[name], zip_path), name)
                except BuildFailedError:
                    if len(candidates) == 1:
                        raise
                    return None

            name, raw = _select_v2_definition(candidates, _read_zip_optional, zip_path.name)
            return _v2_identity(raw, PurePosixPath(name).stem, zip_path.name)
    raise IntegrationNotFoundError(_not_built_message(zip_path))


def _zip_package_files(members: Iterable[zipfile.ZipInfo]) -> dict[str, zipfile.ZipInfo]:
    """Map the files of the package root inside an archive to their entries.

    Mirrors extraction plus `_unwrap_single_folder`: ignored entries are
    dropped, and when everything sits in one top-level folder, paths are
    relative to it.

    Args:
        members: The (already checked) archive entries.

    Returns:
        Package-relative POSIX paths of the files, mapped to their entries.

    """
    entries: list[tuple[str, zipfile.ZipInfo]] = [
        (name, member) for member in members if (name := _entry_name(member.filename)) and not _is_ignored_entry(name)
    ]
    root_files: list[str] = [name for name, member in entries if "/" not in name and not member.is_dir()]
    tops: set[str] = {name.split("/", 1)[0] for name, _ in entries}
    prefix: str = ""
    if not root_files and len(tops) == 1:
        prefix = f"{tops.pop()}/"
    return {
        name.removeprefix(prefix): member for name, member in entries if not member.is_dir() and name.startswith(prefix)
    }


def _entry_name(name: str) -> str:
    # Normalize Windows separators and drop empty / `.` components (`..` is already rejected).
    return "/".join(part for part in name.replace("\\", "/").split("/") if part not in {"", "."})


def _is_v2_action_entry(name: str) -> bool:
    folder, _, file_name = name.partition("/")
    return (
        folder == V2_ACTIONS_DIR
        and bool(file_name)
        and "/" not in file_name
        and PurePosixPath(file_name).suffix in {JSON_SUFFIX, PYTHON_SUFFIX}
    )


def _read_zip_text(archive: zipfile.ZipFile, member: zipfile.ZipInfo, zip_path: Path) -> str:
    too_large: str = f"{member.filename} in {zip_path.name} is larger than {MAX_DEFINITION_BYTES // 1024 // 1024} MiB."
    if member.file_size > MAX_DEFINITION_BYTES:
        raise BuildFailedError(too_large)
    with archive.open(member) as handle:
        data: bytes = handle.read(MAX_DEFINITION_BYTES + 1)
    if len(data) > MAX_DEFINITION_BYTES:
        raise BuildFailedError(too_large)
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        msg: str = f"Could not read {member.filename} in {zip_path.name}: {e}"
        raise BuildFailedError(msg) from e


def _extract_package_zip(zip_path: Path, dest: Path) -> Path:
    """Safely extract a package `.zip` and return its package root.

    Every entry is checked before anything is written: absolute paths, `..`
    components, symlinks, control characters, and archives exceeding the entry
    count or uncompressed size caps are rejected. Windows backslash separators
    are normalized to POSIX paths so archives built on Windows extract cleanly.
    When everything sits in one top-level folder (ignoring `__MACOSX`), that
    folder is the package root.

    Args:
        zip_path: The archive.
        dest: An empty temporary folder.

    Returns:
        The package root inside `dest`.

    Raises:
        BuildFailedError: If the archive is corrupt, unsafe, or exceeds size or
            entry limits.

    """
    dest.mkdir(parents=True, exist_ok=True)
    root: Path = dest.resolve()
    with _as_build_failure(zip_path.name), zipfile.ZipFile(zip_path) as archive:
        members: list[zipfile.ZipInfo] = archive.infolist()
        if len(members) > MAX_ARCHIVE_ENTRIES:
            msg: str = f"Refusing to extract {zip_path.name}: too many archive entries (max {MAX_ARCHIVE_ENTRIES})."
            raise BuildFailedError(msg)
        declared_total: int = 0
        for member in members:
            _check_archive_member(member, root, zip_path)
            declared_total += member.file_size
        if declared_total > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
            limit_mb: int = MAX_ARCHIVE_UNCOMPRESSED_BYTES // (1024 * 1024)
            msg = f"Refusing to extract {zip_path.name}: uncompressed size exceeds {limit_mb} MiB."
            raise BuildFailedError(msg)
        written_total: int = 0
        for member in members:
            normalized: str = _entry_name(member.filename)
            if not normalized or _is_ignored_entry(normalized):
                continue
            target: Path = (root / PurePosixPath(normalized)).resolve()
            if not target.is_relative_to(root):
                msg = f"Refusing to extract {zip_path.name}: unsafe archive entry {member.filename!r}."
                raise BuildFailedError(msg)
            if member.is_dir() or member.filename.endswith(("/", "\\")):
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as src_handle, target.open("wb") as dst_handle:
                while chunk := src_handle.read(EXTRACT_CHUNK_BYTES):
                    written_total += len(chunk)
                    if written_total > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                        limit_mb = MAX_ARCHIVE_UNCOMPRESSED_BYTES // (1024 * 1024)
                        msg = f"Refusing to extract {zip_path.name}: uncompressed size exceeds {limit_mb} MiB."
                        raise BuildFailedError(msg)
                    dst_handle.write(chunk)
    return _unwrap_single_folder(root)


def _check_archive_member(member: zipfile.ZipInfo, root: Path | None, zip_path: Path) -> None:
    name: str = member.filename
    posix_name: str = name.replace("\\", "/")
    parts: tuple[str, ...] = PurePosixPath(posix_name).parts
    is_absolute: bool = PurePosixPath(posix_name).is_absolute() or bool(PureWindowsPath(name).drive)
    is_symlink: bool = stat.S_ISLNK(member.external_attr >> 16)
    escapes: bool = root is not None and not (root / PurePosixPath(posix_name)).resolve().is_relative_to(root)
    has_control: bool = any(not char.isprintable() for char in name)
    if is_absolute or ".." in parts or is_symlink or escapes or has_control:
        msg: str = (
            f"Refusing to extract {zip_path.name}: unsafe archive entry {name!r} "
            "(absolute, '..', symlink, or control character)."
        )
        raise BuildFailedError(msg)


def _is_ignored_entry(name: str) -> bool:
    return any(part in IGNORED_ARCHIVE_ENTRIES for part in PurePosixPath(name).parts)


def _unwrap_single_folder(root: Path) -> Path:
    entries: list[Path] = [e for e in root.iterdir() if e.name not in IGNORED_ARCHIVE_ENTRIES]
    if any(e.is_file() for e in entries):
        return root
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return root


def _normalize_v2_to_v1(source: Path, dest: Path, label: str) -> None:
    """Convert a V2 IDE export folder into the V1 package layout accepted by both platforms."""
    definition_path: Path = _v2_definition_file_or_raise(source, label)
    raw: SingleJson = _read_json_object(definition_path)
    identity: BuiltPackageInfo = _v2_identity(raw, definition_path.stem, label)
    v1_def: SingleJson = _v2_integration_to_v1(raw, identity)
    integration_is_custom: bool = bool(v1_def["IsCustom"])
    dest.mkdir(parents=True)
    _write_json(
        dest / mp.core.constants.INTEGRATION_DEF_FILE.format(identity.identifier),
        v1_def,
    )

    item_folders: dict[str, _ItemFolder] = {folder.v2_dir: folder for folder in _ITEM_FOLDERS}
    for child in sorted(source.iterdir()):
        if child == definition_path or child.name.casefold() == METADATA_FILE or child.name in IGNORED_ARCHIVE_ENTRIES:
            continue
        if child.is_dir() and child.name in item_folders:
            _normalize_item_folder(
                child, dest, item_folders[child.name], identity.identifier, default_custom=integration_is_custom
            )
        elif child.is_dir():
            shutil.copytree(child, dest / child.name)
        else:
            shutil.copy2(child, dest / child.name)


def _normalize_item_folder(
    source: Path, dest: Path, folder: _ItemFolder, identifier: str, *, default_custom: bool = True
) -> None:
    def_dir: Path = dest / folder.def_dir
    script_dir: Path = dest / folder.script_dir
    def_dir.mkdir(parents=True, exist_ok=True)
    script_dir.mkdir(parents=True, exist_ok=True)
    for item in sorted(source.iterdir()):
        if not item.is_file():
            continue
        if item.suffix == JSON_SUFFIX:
            data: SingleJson = _read_json_object(item)
            normalized: SingleJson = folder.normalizer(data, identifier, item.stem, default_custom=default_custom)
            _write_json(def_dir / f"{item.stem}{folder.def_suffix}", normalized)
            inline_script: object = data.get("Script")
            script: Path = script_dir / f"{item.stem}{folder.script_suffix}"
            if isinstance(inline_script, str) and inline_script and not (source / script.name).is_file():
                script.write_text(inline_script, encoding="utf-8", newline="\n")
        elif item.suffix == folder.script_suffix:
            shutil.copy2(item, script_dir / item.name)


def _v2_integration_to_v1(raw: SingleJson, identity: BuiltPackageInfo) -> SingleJson:
    definition: SingleJson = {
        key: value
        for key, value in raw.items()
        if key not in {"Parameters", "parameters", "Name", "name", "identifier", "displayName", "Custom", "custom"}
    }
    svg: object = _first(raw, "SvgImage", "SVGImage", "SvgIcon", "svgIcon")
    definition.update({
        "Identifier": identity.identifier,
        "DisplayName": identity.display_name,
        "MarketingDisplayName": _text(raw.get("MarketingDisplayName")) or identity.display_name,
        "Description": _text(_first(raw, "Description", "description")),
        "Version": _as_float(_first(raw, "Version", "version")),
        "PythonVersion": _python_version(_first(raw, "PythonVersion", "pythonVersion")),
        "IsCustom": _as_bool(_first(raw, "Custom", "IsCustom", "custom"), default=True),
        "IsCertified": _as_bool(_first(raw, "Certified", "IsCertified", "certified"), default=False),
        "IsPowerUp": _as_bool(raw.get("IsPowerUp"), default=False),
        "MinimumSystemVersion": _as_float(raw.get("MinimumSystemVersion")),
        "ImageBase64": _text(_first(raw, "ImageBase64", "Image", "image")),
        "SvgImage": _text(svg),
        "DocumentationLink": _first(raw, "DocumentationLink", "documentationUri") or None,
        "ShouldInstalledInSystem": _as_bool(raw.get("ShouldInstalledInSystem"), default=False),
        "IsAvailableForCommunity": _as_bool(raw.get("IsAvailableForCommunity"), default=True),
        "IntegrationProperties": [
            _v2_integration_property(prop, identity.identifier)
            for prop in _as_list(_first(raw, "Parameters", "IntegrationProperties", "parameters"))
            if isinstance(prop, dict)
        ],
    })
    return definition


def _v2_integration_property(prop: SingleJson, identifier: str) -> SingleJson:
    # Preserve `PropertyName` as the configuration key and map `DisplayName` to `PropertyDisplayName`.
    resource_name: str = _text(_first(prop, "Name", "name"))
    display_name: str = _text(_first(prop, "DisplayName", "displayName", "PropertyDisplayName", "propertyDisplayName"))
    name: str = (
        _text(_first(prop, "PropertyName", "propertyName"))
        or ("" if resource_name.startswith(RESOURCE_NAME_PREFIX) else resource_name)
        or display_name
    )
    value: object = _first(prop, "Value", "value")
    return {
        "IntegrationIdentifier": identifier,
        "PropertyName": name,
        "PropertyDisplayName": display_name or name,
        "PropertyDescription": _text(_first(prop, "PropertyDescription", "Description", "description")),
        "IsMandatory": _as_bool(_first(prop, "Mandatory", "IsMandatory", "mandatory"), default=False),
        "Value": _first(prop, "DefaultValue", "defaultValue") if value is None else value,
        "PropertyType": _script_param_type(_first(prop, "PropertyType", "Type", "type")),
    }


def _v2_item_integration(raw: SingleJson, fallback: str) -> str:
    value: str = _text(_first(raw, "Integration", "IntegrationIdentifier", "identifier"))
    return value if value and not value.startswith(RESOURCE_NAME_PREFIX) else fallback


def _v2_action_to_v1(raw: SingleJson, identifier: str, stem: str, *, default_custom: bool = True) -> SingleJson:
    action: SingleJson = _without(
        raw,
        "DisplayName",
        "displayName",
        "Async",
        "Author",
        "Custom",
        "Enabled",
        "AsyncPollingIntervalSeconds",
        "AsyncTotalTimeoutSeconds",
    )
    action.update({
        "Name": _v2_item_name(raw, stem),
        "Description": _text(_first(raw, "Description", "description")),
        "IsAsync": _as_bool(_first(raw, "Async", "IsAsync", "async"), default=False),
        "ScriptResultName": _text(_first(raw, "ScriptResultName", "scriptResultName")) or DEFAULT_SCRIPT_RESULT_NAME,
        "Creator": _text(_first(raw, "Author", "Creator", "author")) or DEFAULT_CREATOR,
        "IsCustom": _as_bool(_first(raw, "Custom", "IsCustom", "custom"), default=default_custom),
        "IsEnabled": _as_bool(_first(raw, "Enabled", "IsEnabled", "enabled"), default=True),
        "IntegrationIdentifier": _v2_item_integration(raw, identifier),
        "DynamicResultsMetadata": [
            _v2_dynamic_result(result) if isinstance(result, dict) else result
            for result in _as_list(_first(raw, "DynamicResults", "DynamicResultsMetadata"))
        ],
        "SimulationDataJson": raw.get("SimulationDataJson") or SIMULATION_DATA_DEFAULT,
        "Version": _as_float(raw.get("Version")),
        "Parameters": [
            _v2_action_parameter(p) for p in _as_list(_first(raw, "Parameters", "parameters")) if isinstance(p, dict)
        ],
    })
    # Rename V2 async polling fields to their V1 `.actiondef` keys.
    async_renames: dict[str, str] = {
        "AsyncPollingIntervalInSeconds": "AsyncPollingIntervalSeconds",
        "TotalIntervalTimeoutForAsyncInSeconds": "AsyncTotalTimeoutSeconds",
    }
    for v1_key, v2_key in async_renames.items():
        seconds: object = _first(raw, v1_key, v2_key)
        if seconds is not None:
            action[v1_key] = seconds
    action.pop("Integration", None)
    action.pop("DynamicResults", None)
    return action


def _v2_dynamic_result(result: SingleJson) -> SingleJson:
    # V2 dynamic results use `DisplayResult`, while V1 `.actiondef` uses `ShowResult`.
    if "ShowResult" in result or "DisplayResult" not in result:
        return result
    renamed: SingleJson = _without(result, "DisplayResult")
    renamed["ShowResult"] = result["DisplayResult"]
    return renamed


def _v2_action_parameter(param: SingleJson) -> SingleJson:
    mandatory: object = _first(param, "Mandatory", "IsMandatory", "mandatory")
    default_value: object = _first(param, "DefaultValue", "defaultValue")
    value: object = _first(param, "Value", "value")
    return {
        "Name": _text(_first(param, "DisplayName", "Name", "displayName", "name")),
        "Description": _text(_first(param, "Description", "description")),
        "IsMandatory": _as_bool(mandatory, default=False),
        "OptionalValues": _as_list(_first(param, "OptionalValues", "optionalValues")),
        "DefaultValue": default_value,
        "Value": default_value if _is_blank(value) else value,
        "Type": ActionParamType[from_legacy_param_type(_first(param, "Type", "type"))].value,
    }


def _v2_connector_to_v1(raw: SingleJson, identifier: str, stem: str, *, default_custom: bool = True) -> SingleJson:
    connector: SingleJson = _v2_common_item(raw, identifier, stem, default_custom=default_custom)
    connector.update({
        "IsConnectorRulesSupported": _as_bool(
            _first(raw, "ConnectorRulesSupported", "IsConnectorRulesSupported"), default=False
        ),
        "Rules": [_v2_connector_rule(rule) if isinstance(rule, dict) else rule for rule in _as_list(raw.get("Rules"))],
        "Parameters": [_v2_connector_parameter(p) for p in _as_list(raw.get("Parameters")) if isinstance(p, dict)],
    })
    connector.pop("ConnectorRulesSupported", None)
    return connector


def _v2_connector_rule(rule: SingleJson) -> SingleJson:
    # V2 connector rules use `DisplayName`/`Type`, while V1 `.connectordef` uses `RuleName`/`RuleType`.
    converted: SingleJson = _without(rule, "DisplayName", "Type")
    converted["RuleName"] = _first(rule, "RuleName") or _text(rule.get("DisplayName"))
    converted["RuleType"] = _enum_code(_first(rule, "RuleType", "Type"), _CONNECTOR_RULE_TYPES, default=0)
    return converted


def _v2_connector_parameter(param: SingleJson) -> SingleJson:
    # In V1 connector definitions, Boolean parameters are never mandatory and `IsAdvanced` defaults to `!Mandatory`.
    parameter: SingleJson = _v2_script_parameter(param)
    mandatory: bool = parameter["IsMandatory"]
    parameter["IsMandatory"] = mandatory and parameter["Type"] != _SCRIPT_PARAM_TYPES["boolean"]
    parameter["IsAdvanced"] = _as_bool(param.get("IsAdvanced"), default=not mandatory)
    parameter["Mode"] = _enum_code(param.get("Mode"), _PARAM_MODES, default=0)
    return parameter


def _v2_job_to_v1(raw: SingleJson, identifier: str, stem: str, *, default_custom: bool = True) -> SingleJson:
    job: SingleJson = _v2_common_item(raw, identifier, stem, default_custom=default_custom)
    job.update({
        "RunIntervalInSeconds": raw.get("RunIntervalInSeconds") or DEFAULT_JOB_INTERVAL_SECONDS,
        "Parameters": [_v2_script_parameter(p) for p in _as_list(raw.get("Parameters")) if isinstance(p, dict)],
    })
    return job


def _v2_widget_to_v1(raw: SingleJson, _identifier: str, stem: str, *, default_custom: bool = True) -> SingleJson:
    _ = default_custom
    widget: SingleJson = dict(raw)
    widget["Title"] = _text(_first(raw, "Title", "DisplayName")) or _v2_item_name(raw, stem)
    widget["Description"] = _text(raw.get("Description"))
    return widget


def _v2_common_item(raw: SingleJson, identifier: str, stem: str, *, default_custom: bool = True) -> SingleJson:
    item: SingleJson = _without(raw, "DisplayName", "displayName", "Author", "Custom", "Enabled")
    item.update({
        "Name": _v2_item_name(raw, stem),
        "Description": _text(raw.get("Description")),
        "Creator": _text(_first(raw, "Author", "Creator")) or DEFAULT_CREATOR,
        "IsCustom": _as_bool(_first(raw, "Custom", "IsCustom"), default=default_custom),
        "IsEnabled": _as_bool(_first(raw, "Enabled", "IsEnabled"), default=True),
        "Integration": _v2_item_integration(raw, identifier),
        "Version": _as_float(raw.get("Version")),
    })
    return item


def _v2_script_parameter(param: SingleJson) -> SingleJson:
    return {
        "Name": _text(_first(param, "DisplayName", "Name")),
        "Description": _text(param.get("Description")),
        "IsMandatory": _as_bool(_first(param, "Mandatory", "IsMandatory"), default=False),
        "DefaultValue": param.get("DefaultValue"),
        "Type": _script_param_type(param.get("Type")),
    }


def _v2_item_name(raw: SingleJson, stem: str) -> str:
    # `DisplayName` is the human name; V2 `Name` holds the OnePlatform resource path (or null).
    display_name: str = _text(_first(raw, "DisplayName", "displayName"))
    if display_name:
        return display_name
    name: str = _text(_first(raw, "Name", "name"))
    return name if name and not name.startswith(RESOURCE_NAME_PREFIX) else stem


_ITEM_FOLDERS: tuple[_ItemFolder, ...] = (
    _ItemFolder(
        V2_ACTIONS_DIR,
        mp.core.constants.OUT_ACTIONS_META_DIR,
        mp.core.constants.OUT_ACTION_SCRIPTS_DIR,
        mp.core.constants.ACTIONS_META_SUFFIX,
        PYTHON_SUFFIX,
        _v2_action_to_v1,
    ),
    _ItemFolder(
        V2_CONNECTORS_DIR,
        mp.core.constants.OUT_CONNECTORS_META_DIR,
        mp.core.constants.OUT_CONNECTOR_SCRIPTS_DIR,
        mp.core.constants.CONNECTORS_META_SUFFIX,
        PYTHON_SUFFIX,
        _v2_connector_to_v1,
    ),
    _ItemFolder(
        V2_JOBS_DIR,
        mp.core.constants.OUT_JOBS_META_DIR,
        mp.core.constants.OUT_JOB_SCRIPTS_DIR,
        mp.core.constants.JOBS_META_SUFFIX,
        PYTHON_SUFFIX,
        _v2_job_to_v1,
    ),
    _ItemFolder(
        V2_WIDGETS_DIR,
        mp.core.constants.OUT_WIDGETS_META_DIR,
        mp.core.constants.OUT_WIDGET_SCRIPTS_DIR,
        JSON_SUFFIX,
        HTML_SUFFIX,
        _v2_widget_to_v1,
    ),
)


def _mark_custom(package: Path) -> None:
    definitions: list[Path] = [
        *package.glob(INTEGRATION_DEF_GLOB),
        *(package / mp.core.constants.OUT_ACTIONS_META_DIR).glob(f"*{mp.core.constants.ACTIONS_META_SUFFIX}"),
        *(package / mp.core.constants.OUT_CONNECTORS_META_DIR).glob(f"*{mp.core.constants.CONNECTORS_META_SUFFIX}"),
        *(package / mp.core.constants.OUT_JOBS_META_DIR).glob(f"*{mp.core.constants.JOBS_META_SUFFIX}"),
    ]
    for definition in definitions:
        data: SingleJson = _read_json_object(definition)
        data["IsCustom"] = True
        _write_json(definition, data)


def _read_json_object(path: Path) -> SingleJson:
    try:
        text: str = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        msg: str = f"Could not read {path.name}: {e}"
        raise BuildFailedError(msg) from e
    return _parse_json_object(text, path.name)


def _parse_json_object(text: str, name: str) -> SingleJson:
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError as e:
        msg: str = f"Could not read {name}: {e}"
        raise BuildFailedError(msg) from e
    if not isinstance(data, dict):
        msg = f"{name} must contain a JSON object."
        raise BuildFailedError(msg)
    return data


def _write_json(path: Path, data: SingleJson) -> None:
    path.write_text(json.dumps(data, indent=4), encoding="utf-8")


def _first(data: SingleJson, *keys: str) -> Any:  # ruff:ignore[any-type]
    # The value of the first key that is present and not None.
    for key in keys:
        value: object = data.get(key)
        if value is not None:
            return value
    return None


def _without(data: SingleJson, *keys: str) -> SingleJson:
    return {key: value for key, value in data.items() if key not in keys}


def _is_blank(value: object) -> bool:
    return value is None or (isinstance(value, str) and not value)


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _as_bool(value: object, *, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().casefold() in {"true", "1", "yes"}
    return bool(value)


def _as_float(value: object) -> float:
    try:
        number: float = float(str(value)) if value is not None else DEFAULT_VERSION
    except ValueError:
        return DEFAULT_VERSION
    return number if math.isfinite(number) else DEFAULT_VERSION


def _as_list(value: object) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _python_version(value: object) -> int:
    if value is None:
        return PYTHON_VERSION_DEFAULT
    code: int = _enum_code(value, _PYTHON_VERSIONS, default=PYTHON_VERSION_DEFAULT)
    return code if code in PYTHON_VERSION_CODES else PYTHON_VERSION_DEFAULT


def _script_param_type(value: object) -> int:
    return _enum_code(value, _SCRIPT_PARAM_TYPES, default=SCRIPT_PARAM_TYPE_STRING)


def _enum_code(value: object, codes: dict[str, int], *, default: int) -> int:
    """Translate a wire enum value written as an integer, a digit string, or a member name.

    Args:
        value: The JSON value.
        codes: Member names folded to lower-case letters and digits, mapped to their codes.
        default: The code for missing or unknown values.

    Returns:
        The integer code.

    """
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if not isinstance(value, str):
        return default
    folded: str = "".join(char for char in value.casefold() if char.isalnum())
    if folded in codes:
        return codes[folded]
    return int(value.strip()) if value.strip().isdecimal() else default
