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

"""Playbook folder (category) resolution and workflow menu-card helpers."""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

import typer

from mp.core.data_models.playbooks.meta.display_info import PlaybookType

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient

logger: logging.Logger = logging.getLogger(__name__)

_IMPORT_PREFIX_RE: re.Pattern[str] = re.compile(r"^(?:IMPORT\s+\d+\s+-\s+)+", re.IGNORECASE)
_COPY_PREFIX_RE: re.Pattern[str] = re.compile(r"^Copy\s+of\s+", re.IGNORECASE)
_COPY_INDEX_SUFFIX_RE: re.Pattern[str] = re.compile(r"\s+-\s+\d+$")


def is_block_card(card: SingleJson) -> bool:
    """Determine whether a workflow menu card or built definition represents a nested block.

    Args:
        card: Workflow menu card or built definition dictionary.

    Returns:
        bool: True if the card represents a nested block, False otherwise.

    """
    raw_type: Any = card.get("playbookType")
    if raw_type is None:
        raw_type = card.get("PlaybookType")
    if raw_type is None:
        raw_type = card.get("type")
    if isinstance(raw_type, bool):
        return False
    if isinstance(raw_type, str):
        return raw_type.strip().upper() in {"1", "NESTED", "BLOCK"}
    return raw_type == PlaybookType.BLOCK.value


def strip_import_prefix(name: str) -> str:
    """Strip SOAR's automatic 'IMPORT <N> - ' collision prefix from a workflow name.

    Args:
        name: Raw workflow display name.

    Returns:
        str: Canonical workflow display name without import prefix.

    """
    return _IMPORT_PREFIX_RE.sub("", name.strip()).strip()


def resolve_imported_canonical_name(raw_name: str, expected_names: set[str] | None = None) -> str:
    """Resolve an imported workflow card's name back to its canonical archive name.

    Handles both SOAR's standard ``IMPORT <N> - <Name>`` collision prefix and the
    ``Copy of <Name>`` / ``Copy of <Name> - <N>`` names produced by SOAR when an
    imported block UUID matches an archived or cross-tenant row. When ``expected_names``
    contains the raw name directly (e.g., ``mp duplicate`` intentionally creating
    ``Copy of <Name>``), the name is preserved without stripping ``Copy of``.

    Args:
        raw_name: Workflow card display name returned by SOAR after import.
        expected_names: Optional set of case-folded workflow names present in the uploaded archive.

    Returns:
        Resolved canonical display name.

    """
    cleaned: str = raw_name.strip()
    if expected_names is not None and cleaned.casefold() in expected_names:
        return cleaned

    unprefixed: str = strip_import_prefix(cleaned)
    if expected_names is None or unprefixed.casefold() in expected_names:
        return unprefixed

    if _COPY_PREFIX_RE.match(unprefixed):
        unindexed_copy: str = strip_import_prefix(_COPY_INDEX_SUFFIX_RE.sub("", unprefixed))
        if unindexed_copy and unindexed_copy.casefold() in expected_names:
            return unindexed_copy
        without_copy: str = strip_import_prefix(_COPY_PREFIX_RE.sub("", unprefixed, count=1))
        if without_copy and without_copy.casefold() in expected_names:
            return without_copy
        without_index: str = strip_import_prefix(_COPY_INDEX_SUFFIX_RE.sub("", without_copy))
        if without_index and without_index.casefold() in expected_names:
            return without_index

    return unprefixed


def filter_cards_by_folder(cards: list[SingleJson], folder: str, *, include_blocks: bool = False) -> list[SingleJson]:
    """Filter workflow menu cards matching a folder (category) name case-insensitively.

    Args:
        cards: Installed workflow menu cards.
        folder: Target folder name.
        include_blocks: Whether to include nested block cards.

    Returns:
        list[SingleJson]: Filtered workflow menu cards in the folder.

    """
    target: str = folder.strip().casefold()
    matched: list[SingleJson] = []
    for card in cards:
        if not include_blocks and is_block_card(card):
            continue
        cat_name: str = str(card.get("categoryName") or "").strip().casefold()
        if cat_name == target:
            matched.append(card)
    return matched


def resolve_or_create_category(
    backend_api: DevEnvClient,
    folder_name: str,
    *,
    create_if_missing: bool,
) -> tuple[int, str]:
    """Resolve a SOAR playbook folder by name, optionally creating it if missing.

    Args:
        backend_api: Authenticated DevEnvClient instance.
        folder_name: Folder display name to look up or create.
        create_if_missing: Create the folder if it does not exist yet.

    Returns:
        tuple[int, str]: Resolved category ID and canonical category name.

    Raises:
        typer.Exit: If the folder is missing and create_if_missing is False.

    """
    cleaned: str = folder_name.strip()
    target_cf: str = cleaned.casefold()
    for cat in backend_api.list_playbook_categories():
        cat_name: str = str(cat.get("name") or "").strip()
        raw_id: Any = cat.get("id")
        if cat_name.casefold() == target_cf and raw_id is not None and not isinstance(raw_id, bool):
            return int(raw_id), cat_name

    if not create_if_missing:
        logger.error("Playbook folder '%s' not found on the SOAR platform.", cleaned)
        raise typer.Exit(1)

    created: SingleJson = backend_api.create_playbook_category(cleaned)
    cat_id: int = int(created["id"])
    resolved_name: str = str(created.get("name") or cleaned)
    logger.info("Created playbook folder '%s' (id=%d).", resolved_name, cat_id)
    return cat_id, resolved_name


def find_card_by_name_or_id(target: str, cards: list[SingleJson]) -> SingleJson:
    """Find an installed workflow card by exact name/UUID or case-insensitive name.

    Args:
        target: Playbook display name or UUID identifier.
        cards: Installed workflow menu cards.

    Returns:
        SingleJson: Matching workflow menu card dictionary.

    Raises:
        typer.Exit: If no matching playbook is found.

    """
    for card in cards:
        if card.get("name") == target or card.get("identifier") == target:
            return card
    target_cf: str = target.strip().casefold()
    for card in cards:
        if str(card.get("name") or "").strip().casefold() == target_cf:
            return card
    logger.error("Playbook '%s' not found in installed playbooks on SOAR platform.", target)
    raise typer.Exit(1)


def ensure_unique_name(desired: str, existing_cf: set[str]) -> str:
    """Return a unique display name by appending ' (2)', ' (3)', etc. on collision.

    Args:
        desired: Desired display name.
        existing_cf: Set of existing case-folded display names.

    Returns:
        str: Unique display name not present in ``existing_cf``.

    """
    candidate: str = desired.strip()
    if candidate.casefold() not in existing_cf:
        return candidate
    counter: int = 2
    while f"{candidate} ({counter})".casefold() in existing_cf:
        counter += 1
    return f"{candidate} ({counter})"
