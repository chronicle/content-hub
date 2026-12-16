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

from typing import NotRequired, Self, TypedDict

from mp.core.data_models.abc import Buildable, RepresentableEnum


class MatchType(RepresentableEnum):
    EQUAL = 0
    CONTAINS = 1
    STARTS_WITH = 2
    GREATER_THAN = 3
    LESS_THAN = 4
    NOT_EQUAL = 5
    NOT_CONTAINS = 6
    IS_EMPTY = 7
    IS_NOT_EMPTY = 8
    CUSTOM = 9
    EQUALS_ANY = 10


class BuiltCondition(TypedDict):
    FieldName: str | None
    Value: str | None
    MatchType: int
    CustomOperatorName: str | None
    Enabled: NotRequired[bool | None]


class NonBuiltCondition(TypedDict):
    field_name: str | None
    value: str | None
    match_type: str
    custom_operator_name: str | None
    enabled: NotRequired[bool | None]


class Condition(Buildable[BuiltCondition, NonBuiltCondition]):
    field_name: str | None = None
    value: str | None
    match_type: MatchType
    custom_operator_name: str | None
    enabled: bool | None = None

    @classmethod
    def _from_built(cls, built: BuiltCondition) -> Self:
        return cls(
            field_name=built.get("FieldName"),
            value=built["Value"],
            match_type=MatchType(built["MatchType"]),
            custom_operator_name=built.get("CustomOperatorName"),
            enabled=built.get("Enabled"),
        )

    @classmethod
    def _from_non_built(cls, non_built: NonBuiltCondition) -> Self:
        return cls(
            field_name=non_built.get("field_name"),
            value=non_built["value"],
            match_type=MatchType.from_string(non_built["match_type"]),
            custom_operator_name=non_built.get("custom_operator_name"),
            enabled=non_built.get("enabled"),
        )

    def to_built(self) -> BuiltCondition:
        """Turn the buildable object into a "built" typed dict.

        Returns:
            The "built" representation of the object.

        """
        built: BuiltCondition = BuiltCondition(
            FieldName=self.field_name,
            Value=self.value,
            MatchType=self.match_type.value,
            CustomOperatorName=self.custom_operator_name,
        )
        if self.enabled is not None:
            built["Enabled"] = self.enabled
        return built

    def to_non_built(self) -> NonBuiltCondition:
        """Turn the buildable object into a "non-built" typed dict.

        Returns:
            The "non-built" representation of the object

        """
        non_built: NonBuiltCondition = NonBuiltCondition(
            field_name=self.field_name,
            value=self.value,
            match_type=self.match_type.to_string(),
            custom_operator_name=self.custom_operator_name,
        )
        if self.enabled is not None:
            non_built["enabled"] = self.enabled
        return non_built
