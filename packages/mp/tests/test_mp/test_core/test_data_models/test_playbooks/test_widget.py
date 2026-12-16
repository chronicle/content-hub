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

from typing import cast

import pytest

from mp.core.data_models.playbooks.widget.metadata import (
    BuiltPlaybookWidgetMetadata,
    NonBuiltPlaybookWidgetMetadata,
    PlaybookWidgetMetadata,
)

from .constants import (
    BUILT_PLAYBOOK_WIDGET_METADATA,
    BUILT_PLAYBOOK_WIDGET_METADATA_WITH_NONE,
    NON_BUILT_PLAYBOOK_WIDGET_METADATA,
    NON_BUILT_PLAYBOOK_WIDGET_METADATA_WITH_NONE,
    PLAYBOOK_WIDGET_METADATA,
    PLAYBOOK_WIDGET_METADATA_WITH_NONE,
)


class TestPlaybookWidgetMetadataDataModel:
    def test_from_built_with_valid_data(self) -> None:
        assert PlaybookWidgetMetadata.from_built("", BUILT_PLAYBOOK_WIDGET_METADATA) == PLAYBOOK_WIDGET_METADATA

    def test_from_non_built_with_valid_data(self) -> None:
        assert PlaybookWidgetMetadata.from_non_built("", NON_BUILT_PLAYBOOK_WIDGET_METADATA) == PLAYBOOK_WIDGET_METADATA

    def test_to_built(self) -> None:
        assert PLAYBOOK_WIDGET_METADATA.to_built() == BUILT_PLAYBOOK_WIDGET_METADATA

    def test_to_non_built(self) -> None:
        assert PLAYBOOK_WIDGET_METADATA.to_non_built() == NON_BUILT_PLAYBOOK_WIDGET_METADATA

    def test_from_built_with_invalid_data_raises_error(self) -> None:
        with pytest.raises(ValueError):  # ruff:ignore[pytest-raises-too-broad]
            PlaybookWidgetMetadata.from_built("", {})

    def test_from_non_built_with_invalid_data_raises_error(self) -> None:
        with pytest.raises(ValueError):  # ruff:ignore[pytest-raises-too-broad]
            PlaybookWidgetMetadata.from_non_built("", {})

    def test_from_built_with_none_values(self) -> None:
        assert (
            PlaybookWidgetMetadata.from_built("", BUILT_PLAYBOOK_WIDGET_METADATA_WITH_NONE)
            == PLAYBOOK_WIDGET_METADATA_WITH_NONE
        )

    def test_from_non_built_with_none_values(self) -> None:
        assert (
            PlaybookWidgetMetadata.from_non_built("", NON_BUILT_PLAYBOOK_WIDGET_METADATA_WITH_NONE)
            == PLAYBOOK_WIDGET_METADATA_WITH_NONE
        )

    def test_to_built_with_none_values(self) -> None:
        assert PLAYBOOK_WIDGET_METADATA_WITH_NONE.to_built() == BUILT_PLAYBOOK_WIDGET_METADATA_WITH_NONE

    def test_to_non_built_with_none_values(self) -> None:
        assert PLAYBOOK_WIDGET_METADATA_WITH_NONE.to_non_built() == NON_BUILT_PLAYBOOK_WIDGET_METADATA_WITH_NONE

    def test_from_built_to_built_is_idempotent(self) -> None:
        assert (
            PlaybookWidgetMetadata.from_built("", BUILT_PLAYBOOK_WIDGET_METADATA).to_built()
            == BUILT_PLAYBOOK_WIDGET_METADATA
        )

    def test_from_non_built_to_non_built_is_idempotent(self) -> None:
        assert (
            PlaybookWidgetMetadata.from_non_built("", NON_BUILT_PLAYBOOK_WIDGET_METADATA).to_non_built()
            == NON_BUILT_PLAYBOOK_WIDGET_METADATA
        )

    def test_from_built_with_null_conditions_group(self) -> None:
        built_with_null_cg: BuiltPlaybookWidgetMetadata = {
            **BUILT_PLAYBOOK_WIDGET_METADATA_WITH_NONE,
            "ConditionsGroup": None,
        }
        actual: PlaybookWidgetMetadata = PlaybookWidgetMetadata.from_built("", built_with_null_cg)
        assert actual == PLAYBOOK_WIDGET_METADATA_WITH_NONE

    def test_from_non_built_with_null_conditions_group(self) -> None:
        non_built_with_null_cg: NonBuiltPlaybookWidgetMetadata = {
            **NON_BUILT_PLAYBOOK_WIDGET_METADATA_WITH_NONE,
            "conditions_group": None,
        }
        actual: PlaybookWidgetMetadata = PlaybookWidgetMetadata.from_non_built("", non_built_with_null_cg)
        assert actual == PLAYBOOK_WIDGET_METADATA_WITH_NONE

    def test_null_and_omitted_description_round_trip(self) -> None:
        built_with_null_desc: BuiltPlaybookWidgetMetadata = {
            **BUILT_PLAYBOOK_WIDGET_METADATA_WITH_NONE,
            "Description": None,
        }
        widget: PlaybookWidgetMetadata = PlaybookWidgetMetadata.from_built("", built_with_null_desc)
        assert widget.description is None

        non_built: NonBuiltPlaybookWidgetMetadata = widget.to_non_built()
        assert non_built["description"] is None
        assert PlaybookWidgetMetadata.from_non_built("", non_built).to_built() == built_with_null_desc

        omitted_built = cast(
            "BuiltPlaybookWidgetMetadata", {k: v for k, v in built_with_null_desc.items() if k != "Description"}
        )
        assert PlaybookWidgetMetadata.from_built("", omitted_built).description is None

        omitted_non_built = cast(
            "NonBuiltPlaybookWidgetMetadata", {k: v for k, v in non_built.items() if k != "description"}
        )
        assert PlaybookWidgetMetadata.from_non_built("", omitted_non_built).description is None
