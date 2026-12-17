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

import json
import logging
from typing import Any, Self, TypedDict

import pydantic  # ruff:ignore[typing-only-third-party-import]

from mp.core.data_models.abc import Buildable

logger: logging.Logger = logging.getLogger(__name__)


class BuiltDynamicResultsMetadata(TypedDict):
    ResultExample: str | dict[str, Any] | list[Any] | None
    ResultName: str
    ShowResult: bool


class NonBuiltDynamicResultsMetadata(TypedDict):
    result_example_path: str | None
    result_name: str
    show_result: bool


class DynamicResultsMetadata(Buildable[BuiltDynamicResultsMetadata, NonBuiltDynamicResultsMetadata]):
    result_example: pydantic.Json[Any] | None
    result_name: str
    show_result: bool

    @classmethod
    def _from_built(cls, built: BuiltDynamicResultsMetadata) -> Self:
        """Create the obj from a built dynamic results metadata dict.

        Args:
            built: the built dict

        Returns:
            A `DynamicResultsMetadata` object

        """
        raw_example: Any = built.get("ResultExample")
        result_example: str | None = _normalize_built_result_example(raw_example, built.get("ResultName", ""))
        return cls(
            result_example=result_example,
            result_name=built["ResultName"],
            show_result=built.get("ShowResult", True),
        )

    @classmethod
    def _from_non_built(cls, non_built: NonBuiltDynamicResultsMetadata) -> Self:
        """Create the obj from a non-built dynamic results metadata dict.

        Args:
            non_built: the non-built dict

        Returns:
            A `DynamicResultsMetadata` object

        """
        return cls(
            result_example=non_built["result_example_path"],
            result_name=non_built["result_name"],
            show_result=non_built["show_result"],
        )

    def to_built(self) -> BuiltDynamicResultsMetadata:
        """Create a built dynamic results metadata dict.

        Returns:
            A built version of the dynamic results metadata dict

        """
        example: str | None = None
        if self.result_example is not None:
            example = json.dumps(self.result_example)

        return BuiltDynamicResultsMetadata(
            ResultExample=example,
            ResultName=self.result_name,
            ShowResult=self.show_result,
        )

    def to_non_built(self) -> NonBuiltDynamicResultsMetadata:
        """Create a non-built dynamic results metadata dict.

        Returns:
            A non-built version of the dynamic results metadata dict

        """
        return NonBuiltDynamicResultsMetadata(
            result_example_path=self.result_example,
            result_name=self.result_name,
            show_result=self.show_result,
        )


def _normalize_built_result_example(raw_example: object, result_name: str) -> str | None:
    if raw_example is None or (isinstance(raw_example, str) and not raw_example):
        return None
    if isinstance(raw_example, (dict, list)):
        return json.dumps(raw_example)
    if isinstance(raw_example, str):
        try:
            json.loads(raw_example)
        except json.JSONDecodeError:
            logger.warning("Invalid JSON in ResultExample for '%s'; preserving raw text as JSON string.", result_name)
            return json.dumps(raw_example)
        return raw_example
    return json.dumps(raw_example)
