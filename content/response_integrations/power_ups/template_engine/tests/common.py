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


from __future__ import annotations

import copy
import json
import pathlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


class MockEntity:
    """Universal mock entity supporting SDK attribute lookup."""

    def __init__(
        self,
        identifier: str,
        entity_type: str = "HOSTNAME",
        additional_properties: SingleJson | None = None,
    ) -> None:
        """Initialize universal mock entity.

        Args:
            identifier: Unique string identifier for the entity.
            entity_type: Type designation string for the entity.
            additional_properties: Optional custom properties mapping.
        """
        self.identifier = identifier
        self.entity_type = entity_type
        self.additional_properties = additional_properties or {}

    def to_dict(self) -> SingleJson:
        """Convert mock entity into standard dictionary format.

        Returns:
            Dictionary payload representing the mock entity attributes.
        """
        return {
            "identifier": self.identifier,
            "entity_type": self.entity_type,
            "additional_properties": self.additional_properties,
        }


CASE_METADATA_KEY: str = "case_metadata"
ALERTS_FULL_DETAILS_KEY: str = "alerts_full_details"
MOCK_CASE_IDENTIFIER: str = "11"
SUCCESS_MESSAGE: str = "Successfully rendered the template."
UNSAFE_TEMPLATE: str = "{{ cycler.__init__.__globals__.os.popen('id').read() }}"

INTEGRATION_PATH: pathlib.Path = pathlib.Path(__file__).parent.parent
MOCK_DATA_PATH: pathlib.Path = INTEGRATION_PATH / "tests" / "mock_data.json"
with open(MOCK_DATA_PATH, "r") as f:
    MOCK_DATA: SingleJson = json.load(f)

ALERT_1_CONTEXT: SingleJson = MOCK_DATA["alert_1_context"]

RENDER_TEMPLATE_PARAMS: SingleJson = MOCK_DATA["render_template_parameters"]
RENDER_TEMPLATE_LIST_PARAMS: SingleJson = MOCK_DATA["render_template_list_parameters"]
RENDER_TEMPLATE_CASE_DATA_PARAMS: SingleJson = MOCK_DATA["render_template_case_data_parameters"]
RENDER_TEMPLATE_UNSAFE_PARAMS: SingleJson = {
    **RENDER_TEMPLATE_PARAMS,
    "Jinja": UNSAFE_TEMPLATE,
}
RENDER_TEMPLATE_CONTEXT: SingleJson = copy.deepcopy(ALERT_1_CONTEXT)
RENDER_TEMPLATE_LIST_CONTEXT: SingleJson = copy.deepcopy(ALERT_1_CONTEXT)
RENDER_TEMPLATE_CASE_DATA_CONTEXT: SingleJson = copy.deepcopy(ALERT_1_CONTEXT)
RENDER_TEMPLATE_UNSAFE_CONTEXT: SingleJson = copy.deepcopy(ALERT_1_CONTEXT)
EXPECTED_RENDER_TEMPLATE_RESULT: str = "Host: &lt;srv-1&gt;"
EXPECTED_RENDER_TEMPLATE_LIST_RESULT: str = "a;b;"
EXPECTED_RENDER_TEMPLATE_CASE_DATA_RESULT: str = "Login from 10.0.0.1"

RENDER_FROM_ARRAY_PARAMS: SingleJson = MOCK_DATA["render_template_from_array_parameters"]
RENDER_FROM_ARRAY_UNSAFE_PARAMS: SingleJson = {
    **RENDER_FROM_ARRAY_PARAMS,
    "Jinja": UNSAFE_TEMPLATE,
}
EXPECTED_RENDER_FROM_ARRAY_RESULT: str = "[A,B]"

ENTITY_IDENTIFIER: str = "HOST-1"
ENTITY_INSIGHT_PARAMS: SingleJson = MOCK_DATA["entity_insight_parameters"]
ENTITY_INSIGHT_NO_INSIGHT_PARAMS: SingleJson = {
    **ENTITY_INSIGHT_PARAMS,
    "Create Insight": "false",
}
ENTITY_INSIGHT_UNSAFE_PARAMS: SingleJson = {
    **ENTITY_INSIGHT_PARAMS,
    "Template": UNSAFE_TEMPLATE,
}
ENTITY_INSIGHT_CONTEXT: SingleJson = copy.deepcopy(ALERT_1_CONTEXT)
ENTITY_INSIGHT_NO_INSIGHT_CONTEXT: SingleJson = copy.deepcopy(ALERT_1_CONTEXT)
ENTITY_INSIGHT_UNSAFE_CONTEXT: SingleJson = copy.deepcopy(ALERT_1_CONTEXT)
ENTITY_INSIGHT_ENTITIES: list[MockEntity] = [
    MockEntity(
        identifier=ENTITY_IDENTIFIER,
        additional_properties={"Identifier": ENTITY_IDENTIFIER, "Type": "HOSTNAME"},
    ),
]
EXPECTED_ENTITY_INSIGHT: str = f"{ENTITY_IDENTIFIER} score 7"
