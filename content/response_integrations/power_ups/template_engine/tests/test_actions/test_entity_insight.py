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

from typing import TYPE_CHECKING

import pytest
from integration_testing.set_meta import set_metadata
from jinja2.exceptions import SecurityError
from TIPCommon.base.action.data_models import ExecutionState

from ...actions import EntityInsight
from ..common import (
    ALERTS_FULL_DETAILS_KEY,
    ENTITY_IDENTIFIER,
    ENTITY_INSIGHT_CONTEXT,
    ENTITY_INSIGHT_ENTITIES,
    ENTITY_INSIGHT_NO_INSIGHT_CONTEXT,
    ENTITY_INSIGHT_NO_INSIGHT_PARAMS,
    ENTITY_INSIGHT_PARAMS,
    ENTITY_INSIGHT_UNSAFE_CONTEXT,
    ENTITY_INSIGHT_UNSAFE_PARAMS,
    EXPECTED_ENTITY_INSIGHT,
    SUCCESS_MESSAGE,
)

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput
    from TIPCommon.types import SingleJson

    from ..core.product import TemplateEngine


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters=ENTITY_INSIGHT_PARAMS,
    input_context=ENTITY_INSIGHT_CONTEXT,
    entities=ENTITY_INSIGHT_ENTITIES,
)
def test_entity_insight_creates_insight(
    template_engine: TemplateEngine,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    """Test EntityInsight renders the template and creates an entity insight."""
    template_engine.set_alerts_full_details(load_mock_data[ALERTS_FULL_DETAILS_KEY])

    EntityInsight.main()

    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message == SUCCESS_MESSAGE
    assert len(template_engine.insights) == 1
    assert EXPECTED_ENTITY_INSIGHT in str(template_engine.insights[0])


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters=ENTITY_INSIGHT_NO_INSIGHT_PARAMS,
    input_context=ENTITY_INSIGHT_NO_INSIGHT_CONTEXT,
    entities=ENTITY_INSIGHT_ENTITIES,
)
def test_entity_insight_without_insight_returns_json_result(
    template_engine: TemplateEngine,
    action_output: MockActionOutput,
) -> None:
    """Test EntityInsight returns the rendered JSON result without an insight."""
    EntityInsight.main()

    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert not template_engine.insights
    assert action_output.results.json_output.json_result == [
        {
            "Entity": ENTITY_IDENTIFIER,
            "EntityResult": {
                "entity_insight": EXPECTED_ENTITY_INSIGHT,
                "template": ENTITY_INSIGHT_NO_INSIGHT_PARAMS["Template"],
            },
        },
    ]


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters=ENTITY_INSIGHT_UNSAFE_PARAMS,
    input_context=ENTITY_INSIGHT_UNSAFE_CONTEXT,
    entities=ENTITY_INSIGHT_ENTITIES,
)
def test_entity_insight_blocks_unsafe_template(
    template_engine: TemplateEngine,
    action_output: MockActionOutput,
) -> None:
    """Test EntityInsight blocks a template that reaches Python internals."""
    with pytest.raises(SecurityError):
        EntityInsight.main()

    assert action_output.results is None
    assert not template_engine.insights
