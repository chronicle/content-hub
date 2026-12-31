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

"""Integration instance Display Name <-> ID resolution for Quick Actions widgets."""

from __future__ import annotations

import dataclasses
import json
import logging
from typing import TYPE_CHECKING, Any

import requests

from mp.core.data_models.common.widget.data import WidgetType

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient

logger: logging.Logger = logging.getLogger(__name__)

INSTANCE_ID_KEY: str = "instanceId"
INSTANCE_DISPLAY_NAME_KEY: str = "instanceDisplayName"
INSTANCE_CONFIG_KEY: str = "instanceConfiguration"
FALLBACK_INSTANCE_KEY: str = "fallbackInstance"
FALLBACK_DISPLAY_NAME_KEY: str = "fallbackInstanceDisplayName"
_NON_INSTANCE_SENTINELS: frozenset[str] = frozenset({"dynamic_instance", "none"})
_QA_WIDGET_TYPE_STRS: frozenset[str] = frozenset({
    WidgetType.QUICK_ACTIONS.name.casefold(),
    str(WidgetType.QUICK_ACTIONS.value),
})


@dataclasses.dataclass(frozen=True, slots=True)
class _InstanceRecord:
    identifier: str
    display_name: str
    integration_id: str
    environment: str
    is_configured: bool


@dataclasses.dataclass(frozen=True, slots=True)
class _InstanceSlot:
    target: dict[str, Any]
    id_key: str
    name_key: str
    label: str
    integration_id: str
    action_name: str


@dataclasses.dataclass(frozen=True, slots=True)
class IntegrationInstanceIndex:
    """Lookup index mapping SOAR Integration Instance IDs and Display Names."""

    by_id: dict[str, _InstanceRecord]
    by_integration_and_name: dict[tuple[str, str], list[_InstanceRecord]]
    by_display_name: dict[str, list[_InstanceRecord]]

    @classmethod
    def from_instances(cls, instances: list[SingleJson]) -> IntegrationInstanceIndex:
        """Build a lookup index from raw ``list_integration_instances`` API dicts.

        Args:
            instances: Raw integration instance objects returned by SOAR / Chronicle API.

        Returns:
            IntegrationInstanceIndex: Indexed lookup structure.

        """
        by_id: dict[str, _InstanceRecord] = {}
        by_integration_and_name: dict[tuple[str, str], list[_InstanceRecord]] = {}
        by_display_name: dict[str, list[_InstanceRecord]] = {}

        for raw in instances:
            record: _InstanceRecord | None = _parse_instance_record(raw)
            if record is None:
                continue
            by_id[record.identifier.casefold()] = record
            if not record.display_name:
                continue
            name_cf: str = record.display_name.casefold()
            if record.integration_id:
                by_integration_and_name.setdefault((record.integration_id.casefold(), name_cf), []).append(record)
            by_display_name.setdefault(name_cf, []).append(record)

        return cls(by_id=by_id, by_integration_and_name=by_integration_and_name, by_display_name=by_display_name)

    def has_id(self, instance_id: str) -> bool:
        """Return whether an integration instance identifier exists in the index.

        Args:
            instance_id: Integration instance UUID identifier.

        Returns:
            bool: True when the identifier exists on the target SOAR instance.

        """
        return instance_id.strip().casefold() in self.by_id

    def display_name_for_id(self, instance_id: str) -> str | None:
        """Look up the display name for an integration instance identifier.

        Args:
            instance_id: Integration instance UUID identifier.

        Returns:
            str | None: Display name if found and non-empty, else None.

        """
        rec: _InstanceRecord | None = self.by_id.get(instance_id.strip().casefold())
        return rec.display_name if rec is not None and rec.display_name else None

    def resolve_id(self, display_name: str, integration_id: str | None = None) -> str | None:
        """Resolve an integration instance display name to its target instance identifier.

        Args:
            display_name: Integration instance display name.
            integration_id: Optional integration identifier to scope the lookup.

        Returns:
            str | None: Resolved integration instance UUID identifier, or None if not found.

        """
        clean_name: str = display_name.strip()
        if not clean_name:
            return None
        name_cf: str = clean_name.casefold()

        if integration_id and integration_id.strip():
            clean_int: str = integration_id.strip()
            candidates: list[_InstanceRecord] = self.by_integration_and_name.get((clean_int.casefold(), name_cf), [])
            return _pick_best_candidate(candidates, clean_name, clean_int) if candidates else None

        all_matches: list[_InstanceRecord] = self.by_display_name.get(name_cf, [])
        if not all_matches:
            return None
        pool: list[_InstanceRecord] = [r for r in all_matches if "__" not in r.integration_id] or all_matches
        distinct_integrations: set[str] = {r.integration_id.casefold() for r in pool if r.integration_id}
        if len(distinct_integrations) > 1:
            logger.warning(
                "Integration instance display name '%s' is ambiguous across integrations (%s); "
                "specify 'integrationIdentifier' to disambiguate.",
                clean_name,
                ", ".join(sorted(distinct_integrations)),
            )
            return None
        return _pick_best_candidate(pool, clean_name, pool[0].integration_id)


@dataclasses.dataclass(slots=True)
class LazyInstanceIndex:
    """Lazily fetches and caches ``IntegrationInstanceIndex`` once per CLI command."""

    backend_api: DevEnvClient
    context: str
    default_empty: bool = False
    _loaded: bool = False
    _index: IntegrationInstanceIndex | None = None

    def get(self) -> IntegrationInstanceIndex | None:
        """Fetch and return the cached instance index, degrading gracefully on API errors.

        Returns:
            IntegrationInstanceIndex | None: Cached index, empty index if ``default_empty``, or None.

        """
        if not self._loaded:
            self._loaded = True
            try:
                self._index = IntegrationInstanceIndex.from_instances(self.backend_api.list_integration_instances("-"))
            except (requests.RequestException, RuntimeError, OSError, ValueError) as exc:
                logger.warning("Failed to fetch integration instances during %s: %s", self.context, exc)
                if self.default_empty:
                    self._index = IntegrationInstanceIndex.from_instances([])
        return self._index


def is_quick_actions_widget_type(raw_type: object) -> bool:
    """Return True when ``raw_type`` represents a Quick Actions widget (int ``21`` or enum string).

    Args:
        raw_type: Widget type value from a Playbook or View payload.

    Returns:
        bool: True if ``raw_type`` identifies a Quick Actions widget.

    """
    if isinstance(raw_type, int) and not isinstance(raw_type, bool):
        return raw_type == WidgetType.QUICK_ACTIONS.value
    return isinstance(raw_type, str) and raw_type.strip().casefold() in _QA_WIDGET_TYPE_STRS


def config_has_quick_actions_instances(config: object) -> bool:
    """Return True if a Quick Actions config contains any instance IDs or display names to map.

    Args:
        config: Parsed widget config dictionary (``DataDefinitionJson`` or view ``config``).

    Returns:
        bool: True when at least one action references an instance display name or ID.

    """
    return any(
        slot.name_key in slot.target or _is_resolvable_str(slot.target.get(slot.id_key))
        for slot in _iter_instance_slots(config)
    )


def replace_quick_actions_ids_with_display_names(config: dict[str, Any], index: IntegrationInstanceIndex) -> bool:
    """Replace integration instance IDs with portable display names inside a Quick Actions config.

    Args:
        config: Quick Actions widget config dictionary to update in place.
        index: Lookup index built from the source SOAR environment's integration instances.

    Returns:
        bool: True if any field in ``config`` was modified.

    """
    changed: bool = False
    for slot in _iter_instance_slots(config):
        raw_id: Any = slot.target.get(slot.id_key)
        if not _is_resolvable_str(raw_id):
            continue
        instance_id: str = str(raw_id).strip()
        display_name: str | None = index.display_name_for_id(instance_id)
        if display_name is None:
            logger.warning(
                "Could not resolve Quick Actions %s '%s' to an integration instance display name; keeping original ID.",
                slot.id_key,
                instance_id,
            )
            continue
        slot.target.pop(slot.id_key, None)
        slot.target[slot.name_key] = display_name
        changed = True
    return changed


def resolve_quick_actions_display_names_to_ids(
    config: dict[str, Any],
    index: IntegrationInstanceIndex,
    *,
    widget_title: str = "",
) -> list[str]:
    """Resolve integration instance display names to target instance IDs inside a Quick Actions config.

    Supports both ``instanceDisplayName`` / ``fallbackInstanceDisplayName`` (produced by ``mp pull``)
    and display names authored directly in ``instanceId`` / ``fallbackInstance``.

    Args:
        config: Quick Actions widget config dictionary to update in place.
        index: Lookup index built from the target SOAR environment's integration instances.
        widget_title: Optional widget title used in validation error messages.

    Returns:
        list[str]: Validation error messages for any display names that could not be resolved.

    """
    errors: list[str] = []
    for slot in _iter_instance_slots(config):
        err: str | None = _resolve_slot(slot, index, widget_title)
        if err is not None:
            errors.append(err)
    return errors


def built_playbook_has_quick_actions(doc: SingleJson) -> bool:
    """Return True if a built playbook JSON contains Quick Actions widgets referencing instances.

    Args:
        doc: Built playbook JSON document.

    Returns:
        bool: True if at least one Quick Actions widget references an instance display name or ID.

    """
    return any(config_has_quick_actions_instances(cfg) for _, cfg in _iter_playbook_qa_configs(doc))


def built_playbook_files_need_quick_actions_push(built_paths: list[Path]) -> bool:
    """Check whether any built playbook JSON file on disk needs Quick Actions instance resolution.

    Args:
        built_paths: Paths to built playbook/block JSON files.

    Returns:
        bool: True if any file contains Quick Actions widgets referencing integration instances.

    """
    for path in built_paths:
        try:
            doc: Any = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(doc, dict) and built_playbook_has_quick_actions(doc):
            return True
    return False


def replace_playbook_quick_actions_ids_with_display_names(doc: SingleJson, index: IntegrationInstanceIndex) -> bool:
    """Replace Quick Actions instance IDs with display names across a built playbook document.

    Args:
        doc: Built playbook JSON document to update in place.
        index: Lookup index built from the source SOAR environment's integration instances.

    Returns:
        bool: True if any widget ``DataDefinitionJson`` in ``doc`` was modified.

    """
    changed: bool = False
    for widget, config in _iter_playbook_qa_configs(doc):
        if replace_quick_actions_ids_with_display_names(config, index):
            _write_widget_data_definition(widget, config)
            changed = True
    return changed


def resolve_playbook_quick_actions_display_names_to_ids(doc: SingleJson, index: IntegrationInstanceIndex) -> list[str]:
    """Resolve Quick Actions instance display names to target IDs across a built playbook document.

    Args:
        doc: Built playbook JSON document to update in place.
        index: Lookup index built from the target SOAR environment's integration instances.

    Returns:
        list[str]: Validation error messages for any display names that could not be resolved.

    """
    errors: list[str] = []
    seen_errors: set[str] = set()
    for widget, config in _iter_playbook_qa_configs(doc):
        before: str = json.dumps(config, sort_keys=True)
        title: str = str(widget.get("Title") or widget.get("title") or "")
        for err in resolve_quick_actions_display_names_to_ids(config, index, widget_title=title):
            if err not in seen_errors:
                seen_errors.add(err)
                errors.append(err)
        if json.dumps(config, sort_keys=True) != before:
            _write_widget_data_definition(widget, config)
    return errors


def _parse_instance_record(raw: object) -> _InstanceRecord | None:
    if not isinstance(raw, dict):
        return None
    resource_name: str = str(raw.get("name") or "")
    identifier: str = str(raw.get("identifier") or raw.get("Identifier") or "").strip()
    if not identifier and "/integrationInstances/" in resource_name:
        identifier = resource_name.rsplit("/integrationInstances/", 1)[-1].strip()
    if not identifier:
        return None

    display_name: str = str(raw.get("displayName") or raw.get("instanceName") or raw.get("DisplayName") or "").strip()
    integration_id: str = str(
        raw.get("integrationIdentifier") or raw.get("integrationName") or raw.get("IntegrationIdentifier") or ""
    ).strip()
    if not integration_id and "/integrations/" in resource_name and "/integrationInstances/" in resource_name:
        integration_id = resource_name.split("/integrations/", 1)[-1].split("/integrationInstances/", 1)[0].strip()

    configured_raw: Any = raw.get("configured") if raw.get("configured") is not None else raw.get("isConfigured")
    return _InstanceRecord(
        identifier=identifier,
        display_name=display_name,
        integration_id=integration_id,
        environment=str(raw.get("environment") or raw.get("environmentIdentifier") or "").strip(),
        is_configured=bool(configured_raw),
    )


def _pick_best_candidate(candidates: list[_InstanceRecord], display_name: str, integration_id: str) -> str:
    if len(candidates) == 1:
        return candidates[0].identifier
    chosen: _InstanceRecord = min(
        candidates,
        key=lambda r: (
            not r.is_configured,
            r.environment != "*",
            r.environment.casefold() != "default environment",
            r.environment.casefold(),
            r.identifier.casefold(),
        ),
    )
    logger.warning(
        "Multiple integration instances named '%s' found for '%s'; selecting '%s' (environment: '%s').",
        display_name,
        integration_id or "<any>",
        chosen.identifier,
        chosen.environment or "<unspecified>",
    )
    return chosen.identifier


def _is_resolvable_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value.strip().casefold() not in _NON_INSTANCE_SENTINELS


def _iter_instance_slots(config: object) -> Iterator[_InstanceSlot]:
    if not isinstance(config, dict):
        return
    actions: Any = config.get("actions")
    if not isinstance(actions, list):
        return
    for action in actions:
        if not isinstance(action, dict):
            continue
        integration_id: str = str(action.get("integrationIdentifier") or action.get("integrationName") or "").strip()
        action_name: str = str(action.get("actionName") or "").strip()
        yield _InstanceSlot(action, INSTANCE_ID_KEY, INSTANCE_DISPLAY_NAME_KEY, "instance", integration_id, action_name)
        inst_cfg: Any = action.get(INSTANCE_CONFIG_KEY)
        if isinstance(inst_cfg, dict):
            yield _InstanceSlot(
                inst_cfg,
                FALLBACK_INSTANCE_KEY,
                FALLBACK_DISPLAY_NAME_KEY,
                "fallback instance",
                integration_id,
                action_name,
            )


def _resolve_slot(slot: _InstanceSlot, index: IntegrationInstanceIndex, widget_title: str) -> str | None:
    if slot.name_key in slot.target:
        return _resolve_named_slot(slot, index, widget_title)
    _resolve_id_slot(slot, index)
    return None


def _resolve_named_slot(slot: _InstanceSlot, index: IntegrationInstanceIndex, widget_title: str) -> str | None:
    raw_name: Any = slot.target.pop(slot.name_key)
    if not _is_resolvable_str(raw_name):
        return None
    display_name: str = str(raw_name).strip()
    resolved_id: str | None = index.resolve_id(display_name, slot.integration_id or None)
    if resolved_id is not None:
        slot.target[slot.id_key] = resolved_id
        scope: str = slot.integration_id or "any integration"
        logger.info("Resolved Quick Actions %s '%s' (%s) -> '%s'.", slot.label, display_name, scope, resolved_id)
        return None
    return _format_missing_instance_error(slot, display_name, widget_title)


def _resolve_id_slot(slot: _InstanceSlot, index: IntegrationInstanceIndex) -> None:
    raw_id: Any = slot.target.get(slot.id_key)
    if not _is_resolvable_str(raw_id):
        return
    candidate: str = str(raw_id).strip()
    if index.has_id(candidate):
        return
    scope: str = slot.integration_id or "any integration"
    resolved_from_id: str | None = index.resolve_id(candidate, slot.integration_id or None)
    if resolved_from_id is not None:
        slot.target[slot.id_key] = resolved_from_id
        logger.info("Resolved Quick Actions %s '%s' (%s) -> '%s'.", slot.label, candidate, scope, resolved_from_id)
        return
    logger.warning(
        "Quick Actions %s '%s' (%s) did not match any instance ID or display name on target environment; "
        "keeping as-is.",
        slot.label,
        candidate,
        scope,
    )


def _format_missing_instance_error(slot: _InstanceSlot, display_name: str, widget_title: str) -> str:
    ctx_parts: list[str] = [
        part
        for part in (
            f"widget '{widget_title}'" if widget_title else "",
            f"action '{slot.action_name}'" if slot.action_name else "",
            f"integration '{slot.integration_id}'" if slot.integration_id else "",
        )
        if part
    ]
    ctx_str: str = f" ({', '.join(ctx_parts)})" if ctx_parts else ""
    return (
        "================================================================================\n"
        "[VALIDATION ERROR] Integration Instance Not Found\n"
        f"Quick Actions {slot.label} display name '{display_name}'{ctx_str} was not found "
        "on the target SOAR platform.\n"
        "Verify that an integration instance with this exact display name exists on the target instance.\n"
        "================================================================================"
    )


def _iter_playbook_qa_configs(doc: SingleJson) -> Iterator[tuple[SingleJson, dict[str, Any]]]:
    widget_lists: list[Any] = [doc.get("WidgetTemplates")]
    widget_lists.extend(
        ov["OverviewTemplate"].get("Widgets")
        for ov in (doc.get("OverviewTemplatesDetails") or [])
        if isinstance(ov, dict) and isinstance(ov.get("OverviewTemplate"), dict)
    )
    defn: Any = doc.get("Definition")
    if isinstance(defn, dict):
        widget_lists.extend(ov.get("Widgets") for ov in (defn.get("OverviewTemplates") or []) if isinstance(ov, dict))

    for raw_widgets in widget_lists:
        if not isinstance(raw_widgets, list):
            continue
        for widget in raw_widgets:
            if not isinstance(widget, dict):
                continue
            raw_type: Any = widget.get("Type") if "Type" in widget else widget.get("type")
            if not is_quick_actions_widget_type(raw_type):
                continue
            config: dict[str, Any] | None = _parse_widget_data_definition(widget)
            if config is not None:
                yield widget, config


def _parse_widget_data_definition(widget: SingleJson) -> dict[str, Any] | None:
    raw_def: Any = widget.get("DataDefinitionJson")
    if isinstance(raw_def, dict):
        return raw_def
    if isinstance(raw_def, str) and raw_def.strip():
        try:
            parsed: Any = json.loads(raw_def)
        except json.JSONDecodeError:
            return None
        if isinstance(parsed, dict):
            return parsed
    return None


def _write_widget_data_definition(widget: SingleJson, config: dict[str, Any]) -> None:
    widget["DataDefinitionJson"] = config if isinstance(widget.get("DataDefinitionJson"), dict) else json.dumps(config)
