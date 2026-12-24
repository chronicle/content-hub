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

from typing import TYPE_CHECKING, Annotated, Any, NotRequired, Self, TypedDict, TypeVar

import pydantic

import mp.core.constants
import mp.core.utils
from mp.core import exclusions
from mp.core.data_models.abc import ComponentMetadata, RepresentableEnum
from mp.core.data_models.common.condition.condition_group import (
    BuiltConditionGroup,
    ConditionGroup,
    LogicalOperator,
    NonBuiltConditionGroup,
)
from mp.core.data_models.common.widget.data import (
    BuiltWidgetDataDefinition,
    HtmlWidgetDataDefinition,
    NonBuiltWidgetDataDefinition,
    WidgetDefinitionScope,
    WidgetSize,
    WidgetType,
)
from mp.core.utils import to_snake_case

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

_WidgetEnumT = TypeVar("_WidgetEnumT", bound=RepresentableEnum)
DEFAULT_HTML_WIDGET_HEIGHT: int = 400


class WidgetScope(RepresentableEnum):
    ALERT = 0
    CASE = 1


class BuiltActionWidgetMetadata(TypedDict):
    Title: str
    Type: int | str
    Scope: NotRequired[int | str]
    ActionIdentifier: str | None
    Description: str
    DataDefinition: BuiltWidgetDataDefinition
    ConditionsGroup: BuiltConditionGroup | None
    DefaultSize: int | str


class NonBuiltActionWidgetMetadata(TypedDict):
    title: str
    type: str
    scope: NotRequired[str]
    action_identifier: NotRequired[str | None]
    description: str
    data_definition: NonBuiltWidgetDataDefinition
    condition_group: NonBuiltConditionGroup | None
    default_size: str


class ActionWidgetMetadata(ComponentMetadata[BuiltActionWidgetMetadata, NonBuiltActionWidgetMetadata]):
    file_name: str
    title: Annotated[
        str,
        pydantic.Field(
            max_length=mp.core.constants.DISPLAY_NAME_MAX_LENGTH,
            pattern=exclusions.get_script_display_name_regex(),
        ),
    ]
    type_: WidgetType
    scope: WidgetScope
    action_identifier: Annotated[
        str | None,
        pydantic.Field(
            max_length=mp.core.constants.DISPLAY_NAME_MAX_LENGTH,
            pattern=exclusions.get_script_display_name_regex(),
        ),
    ]
    description: Annotated[
        str,
        pydantic.Field(max_length=mp.core.constants.LONG_DESCRIPTION_MAX_LENGTH),
    ]
    data_definition: HtmlWidgetDataDefinition
    condition_group: ConditionGroup
    default_size: WidgetSize

    @classmethod
    def from_built_path(cls, path: Path) -> list[Self]:
        """Create based on the metadata files found in the 'built' integration path.

        Args:
            path: the path to the built integration

        Returns:
            A sequence of `WidgetMetadata` objects

        """
        meta_path: Path = path / mp.core.constants.OUT_WIDGETS_META_DIR
        if not meta_path.exists():
            return []

        return [cls._from_built_path(p) for p in meta_path.rglob(f"*{mp.core.constants.JSON_SUFFIX}")]

    @classmethod
    def from_non_built_path(cls, path: Path) -> list[Self]:
        """Create based on the metadata files found in the non-built-integration path.

        Args:
            path: the path to the "non-built" integration

        Returns:
            A list of `WidgetMetadata` objects

        """
        meta_path: Path = path / mp.core.constants.WIDGETS_DIR
        if not meta_path.exists():
            return []

        widgets: list[Self] = []
        for yaml_path in meta_path.rglob(f"*{mp.core.constants.YAML_SUFFIX}"):
            widget: Self = cls._from_non_built_path(yaml_path)
            html_path: Path = yaml_path.with_suffix(".html")
            if html_path.is_file():
                widget.data_definition.html_content = html_path.read_text(encoding="utf-8")
            widgets.append(widget)
        return widgets

    @classmethod
    def _from_built(cls, file_name: str, built: BuiltActionWidgetMetadata) -> Self:
        raw_cond: BuiltConditionGroup | None = built.get("ConditionsGroup")
        raw_action_id: str | None = built.get("ActionIdentifier") or None
        raw_data_def: BuiltWidgetDataDefinition = _normalize_built_widget_data_def(built.get("DataDefinition") or {})
        return cls(
            file_name=file_name,
            title=built["Title"],
            type_=_parse_widget_enum(built.get("Type"), WidgetType, WidgetType.HTML),
            scope=_parse_widget_enum(built.get("Scope"), WidgetScope, WidgetScope.ALERT),
            action_identifier=raw_action_id,
            description=built.get("Description") or "",
            data_definition=HtmlWidgetDataDefinition.from_built("", raw_data_def),
            condition_group=(
                ConditionGroup.from_built(raw_cond)
                if raw_cond and raw_cond.get("Conditions") is not None
                else ConditionGroup(conditions=[], logical_operator=LogicalOperator.AND)
            ),
            default_size=_parse_widget_size(built.get("DefaultSize")),
        )

    @classmethod
    def _from_non_built(cls, file_name: str, non_built: NonBuiltActionWidgetMetadata) -> Self:
        raw_cond: NonBuiltConditionGroup | None = non_built.get("condition_group")
        return cls(
            file_name=file_name,
            title=non_built["title"],
            type_=WidgetType.from_string(non_built["type"]),
            scope=WidgetScope.from_string(
                non_built.get("scope", WidgetScope.ALERT.to_string()),
            ),
            action_identifier=non_built.get("action_identifier") or None,
            description=non_built.get("description") or "",
            data_definition=HtmlWidgetDataDefinition.from_non_built(
                "",
                non_built["data_definition"],
            ),
            condition_group=(
                ConditionGroup.from_non_built(raw_cond)
                if raw_cond and raw_cond.get("conditions") is not None
                else ConditionGroup(conditions=[], logical_operator=LogicalOperator.AND)
            ),
            default_size=WidgetSize.from_string(non_built["default_size"]),
        )

    def to_built(self) -> BuiltActionWidgetMetadata:
        """Create a built widget metadata dict.

        Returns:
            A built version of the widget metadata dict

        """
        return BuiltActionWidgetMetadata(
            Title=self.title,
            Type=self.type_.value,
            Scope=self.scope.value,
            ActionIdentifier=self.action_identifier,
            Description=self.description,
            DataDefinition=self.data_definition.to_built(),
            ConditionsGroup=self.condition_group.to_built(),
            DefaultSize=self.default_size.value,
        )

    def to_non_built(self) -> NonBuiltActionWidgetMetadata:
        """Create a non-built widget metadata dict.

        Returns:
            A non-built version of the widget metadata dict

        """
        non_built: NonBuiltActionWidgetMetadata = NonBuiltActionWidgetMetadata(
            title=self.title,
            type=self.type_.to_string(),
            scope=self.scope.to_string(),
            action_identifier=self.action_identifier,
            description=self.description,
            data_definition=self.data_definition.to_non_built(),
            condition_group=self.condition_group.to_non_built(),
            default_size=self.default_size.to_string(),
        )
        mp.core.utils.remove_none_entries_from_mapping(non_built)
        return non_built


_WIDGET_ENUM_ALIASES: dict[str, str] = {
    "one_third_width": "third_width",
    "two_third_width": "two_thirds_width",
    "json_results": "json_result",
    "entities_highlight": "entities_highlights",
    "siem_alerts": "composite_alert",
}


def _parse_widget_enum(raw: int | str | None, enum_cls: type[_WidgetEnumT], default: _WidgetEnumT) -> _WidgetEnumT:
    if raw is None:
        return default
    if isinstance(raw, str):
        snake: str = to_snake_case(raw.strip())
        alias: str = _WIDGET_ENUM_ALIASES.get(snake, snake)
        candidates: tuple[int | str, ...] = (raw, snake, alias)
    else:
        candidates = (raw,)
    for candidate in candidates:
        try:
            parsed: _WidgetEnumT | None = enum_cls.parse_optional(candidate)
        except ValueError:
            continue
        if parsed is not None:
            return parsed
    return default


def _parse_widget_size(raw: int | str | None) -> WidgetSize:
    if raw in {None, 0, "0", ""}:
        return WidgetSize.HALF_WIDTH
    return _parse_widget_enum(raw, WidgetSize, WidgetSize.HALF_WIDTH)


def _normalize_built_widget_data_def(raw: Mapping[str, Any]) -> BuiltWidgetDataDefinition:
    height_raw: Any = raw.get("htmlHeight", raw.get("HtmlHeight", DEFAULT_HTML_WIDGET_HEIGHT))
    try:
        html_height: int = int(height_raw)
    except (TypeError, ValueError):
        html_height = DEFAULT_HTML_WIDGET_HEIGHT
    safe_rendering: bool = bool(raw.get("safeRendering", raw.get("SafeRendering", False)))
    w_type: WidgetType = _parse_widget_enum(raw.get("type", raw.get("Type")), WidgetType, WidgetType.HTML)
    w_scope: WidgetDefinitionScope = _parse_widget_enum(
        raw.get("widgetDefinitionScope", raw.get("WidgetDefinitionScope")),
        WidgetDefinitionScope,
        WidgetDefinitionScope.BOTH,
    )
    normalized: BuiltWidgetDataDefinition = {
        "htmlHeight": html_height,
        "safeRendering": safe_rendering,
        "type": w_type.value,
        "widgetDefinitionScope": w_scope.value,
    }
    html_content: Any = raw.get("htmlContent", raw.get("HtmlContent"))
    if isinstance(html_content, str):
        normalized["htmlContent"] = html_content
    return normalized
