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

"""Helpers for detecting and blocking internally managed integrations."""

from __future__ import annotations

import io
import json
import logging
import zipfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Literal, NoReturn

import typer
import yaml

logger: logging.Logger = logging.getLogger(__name__)

_INTERNAL_VISIBILITY_KIND: str = "internal"
_ALWAYS_INVISIBLE_VALUE: str = "alwaysinvisible"
_INTEGRATION_DEF_PREFIX: str = "Integration-"
_INTEGRATION_DEF_SUFFIXES: frozenset[str] = frozenset({".def", ".json"})


def is_internal_integration_metadata(data: Mapping[str, Any]) -> bool:
    """Return True if parsed integration metadata marks an internally managed integration.

    Checks both the top-level ``Internal``/``internal`` boolean flag and
    ``FeatureTags.IntegrationVisibilityProperties`` entries marked with
    ``Kind: "Internal"`` or ``Value: "alwaysInvisible"``.

    Args:
        data: Parsed integration definition dictionary (from JSON, YAML, or API response).

    Returns:
        True if the integration is internally managed, False otherwise.

    """
    if data.get("Internal") is True or data.get("internal") is True:
        return True

    feature_tags: Any = data.get("FeatureTags") or data.get("featureTags") or data.get("feature_tags")
    if not isinstance(feature_tags, Mapping):
        return False

    visibility_props: Any = (
        feature_tags.get("IntegrationVisibilityProperties")
        or feature_tags.get("integrationVisibilityProperties")
        or feature_tags.get("integration_visibility_properties")
    )
    if not isinstance(visibility_props, list):
        return False

    for prop in visibility_props:
        if not isinstance(prop, Mapping):
            continue
        kind: str = str(prop.get("Kind") or prop.get("kind") or "").strip().casefold()
        value: str = str(prop.get("Value") or prop.get("value") or "").strip().casefold()
        if kind == _INTERNAL_VISIBILITY_KIND or value == _ALWAYS_INVISIBLE_VALUE:
            return True

    return False


def is_internal_integration_source(source_path: Path) -> bool:
    """Return True if a local integration directory represents an internal integration.

    Inspects ``definition.yaml`` (non-built) and any top-level ``Integration-*.def``
    or ``Integration-*.json`` files (built or half-built).

    Args:
        source_path: Path to the integration directory.

    Returns:
        True if any local definition file marks the integration as internal.

    """
    definition_yaml: Path = source_path / "definition.yaml"
    if definition_yaml.is_file():
        try:
            raw_yaml: Any = yaml.safe_load(definition_yaml.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            logger.debug("Could not parse %s while checking internal flag.", definition_yaml)
        else:
            if isinstance(raw_yaml, Mapping) and is_internal_integration_metadata(raw_yaml):
                return True

    if source_path.is_dir():
        for def_file in sorted(source_path.iterdir()):
            if (
                def_file.is_file()
                and def_file.name.startswith(_INTEGRATION_DEF_PREFIX)
                and def_file.suffix.lower() in _INTEGRATION_DEF_SUFFIXES
            ):
                try:
                    raw_json: Any = json.loads(def_file.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    logger.debug("Could not parse %s while checking internal flag.", def_file)
                    continue
                if isinstance(raw_json, Mapping) and is_internal_integration_metadata(raw_json):
                    return True

    return False


def is_internal_integration_zip(zip_path: Path) -> bool:
    """Return True if a zipped integration package marks an internally managed integration.

    Args:
        zip_path: Path to the integration ZIP archive.

    Returns:
        True if the package definition inside the ZIP indicates an internal integration.

    """
    if not zip_path.is_file() or not zipfile.is_zipfile(zip_path):
        return False
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            return _is_internal_in_zipfile(zf)
    except (OSError, zipfile.BadZipFile):
        return False


def is_internal_integration_zip_bytes(data: bytes) -> bool:
    """Return True if raw ZIP bytes represent an internally managed integration.

    Args:
        data: Raw ZIP archive bytes.

    Returns:
        True if the package definition inside the ZIP indicates an internal integration.

    """
    if not data:
        return False
    buf: io.BytesIO = io.BytesIO(data)
    if not zipfile.is_zipfile(buf):
        return False
    buf.seek(0)
    try:
        with zipfile.ZipFile(buf, "r") as zf:
            return _is_internal_in_zipfile(zf)
    except (OSError, zipfile.BadZipFile):
        return False


def extract_integration_identifier_from_zip(zip_path: Path) -> str | None:
    """Extract the integration identifier from a zipped package definition if present.

    Args:
        zip_path: Path to the integration ZIP archive.

    Returns:
        The integration identifier string, or None if unavailable.

    """
    if not zip_path.is_file() or not zipfile.is_zipfile(zip_path):
        return None
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member_name, parsed in _iter_zip_integration_defs(zf):
                identifier: Any = parsed.get("Identifier") or parsed.get("identifier")
                if isinstance(identifier, str) and identifier.strip():
                    return identifier.strip()
                stem: str = Path(member_name).stem.removeprefix(_INTEGRATION_DEF_PREFIX).strip()
                if stem:
                    return stem
    except (OSError, zipfile.BadZipFile):
        return None
    return None


def collect_internal_integration_identifiers(
    records: Iterable[Mapping[str, Any]],
    *,
    include_display_name: bool = False,
) -> frozenset[str]:
    """Collect normalized identifiers for all internally managed integrations.

    Also includes staging copies whose ``productionIdentifier``/``production_identifier``
    references an internally managed production integration.

    Args:
        records: Integration records from Chronicle 1P or Legacy SOAR APIs.
        include_display_name: Whether to include display names in the returned set.

    Returns:
        Frozenset of lowercased/casefolded identifiers belonging to internal integrations.

    """
    materialized: list[Mapping[str, Any]] = list(records)
    internal_ids: set[str] = set()

    for record in materialized:
        if is_internal_integration_metadata(record):
            internal_ids.update(_record_keys(record, include_display_name=include_display_name))

    if not internal_ids:
        return frozenset()

    for record in materialized:
        prod_id: str = _normalize_key(
            record.get("productionIdentifier")
            or record.get("production_identifier")
            or record.get("ProductionIdentifier")
        )
        if prod_id and prod_id in internal_ids:
            internal_ids.update(_record_keys(record, include_display_name=include_display_name))

    return frozenset(internal_ids)


def raise_internal_integration_error(
    integration: str,
    *,
    operation: Literal["pull", "push"],
) -> NoReturn:
    """Log a clear error for an internally managed integration and exit non-zero.

    Args:
        integration: Integration identifier or display name.
        operation: Blocked operation ("pull" or "push").

    Raises:
        typer.Exit: Always exits with code 1.

    """
    logger.error(
        "Integration '%s' is an internally managed integration and cannot be %sed.",
        integration,
        operation,
    )
    raise typer.Exit(1)


def format_internal_integration_error(
    integration: str,
    *,
    operation: Literal["pull", "push"],
) -> str:
    """Return a consistent error message for a blocked internal integration operation.

    Args:
        integration: Integration identifier or display name.
        operation: Blocked operation ("pull" or "push").

    Returns:
        Human-readable error string.

    """
    return f"Integration '{integration}' is an internally managed integration and cannot be {operation}ed."


def _is_internal_in_zipfile(zf: zipfile.ZipFile) -> bool:
    return any(is_internal_integration_metadata(parsed) for _, parsed in _iter_zip_integration_defs(zf))


def _iter_zip_integration_defs(zf: zipfile.ZipFile) -> Iterable[tuple[str, Mapping[str, Any]]]:
    for info in sorted(zf.infolist(), key=lambda entry: entry.filename):
        if info.is_dir():
            continue
        file_path: Path = Path(info.filename)
        if (
            file_path.name.startswith(_INTEGRATION_DEF_PREFIX)
            and file_path.suffix.lower() in _INTEGRATION_DEF_SUFFIXES
        ):
            try:
                raw_json: Any = json.loads(zf.read(info.filename).decode("utf-8"))
            except (KeyError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(raw_json, Mapping):
                yield info.filename, raw_json


def _record_keys(record: Mapping[str, Any], *, include_display_name: bool) -> set[str]:
    keys: set[str] = set()
    for field in (
        "identifier",
        "Identifier",
        "productionIdentifier",
        "production_identifier",
        "ProductionIdentifier",
    ):
        key: str = _normalize_key(record.get(field))
        if key:
            keys.add(key)

    raw_name: Any = record.get("name") or record.get("Name")
    if isinstance(raw_name, str) and raw_name.strip():
        keys.add(raw_name.rsplit("/", 1)[-1].strip().casefold())

    if include_display_name:
        for field in ("displayName", "display_name", "DisplayName"):
            key = _normalize_key(record.get(field))
            if key:
                keys.add(key)

    return keys


def _normalize_key(value: object) -> str:
    return value.strip().casefold() if isinstance(value, str) and value.strip() else ""
