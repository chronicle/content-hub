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

from ...actions import RenderTemplate
from ..common import (
    ALERTS_FULL_DETAILS_KEY,
    EXPECTED_RENDER_TEMPLATE_CASE_DATA_RESULT,
    EXPECTED_RENDER_TEMPLATE_LIST_RESULT,
    EXPECTED_RENDER_TEMPLATE_RESULT,
    RENDER_TEMPLATE_CASE_DATA_CONTEXT,
    RENDER_TEMPLATE_CASE_DATA_PARAMS,
    RENDER_TEMPLATE_CONTEXT,
    RENDER_TEMPLATE_LIST_CONTEXT,
    RENDER_TEMPLATE_LIST_PARAMS,
    RENDER_TEMPLATE_PARAMS,
    RENDER_TEMPLATE_UNSAFE_CONTEXT,
    RENDER_TEMPLATE_UNSAFE_PARAMS,
    SUCCESS_MESSAGE,
)

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput
    from TIPCommon.types import SingleJson

    from ..core.product import TemplateEngine
    from ..core.session import TemplateEngineSession


@pytest.mark.execution_scope("Alert")
@set_metadata(parameters=RENDER_TEMPLATE_PARAMS, input_context=RENDER_TEMPLATE_CONTEXT)
def test_render_template_dict_input_success(
    template_engine: TemplateEngine,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    """Test RenderTemplate renders a JSON object with escaped values."""
    template_engine.set_alerts_full_details(load_mock_data[ALERTS_FULL_DETAILS_KEY])

    RenderTemplate.main()

    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message == SUCCESS_MESSAGE
    assert action_output.results.result_value == EXPECTED_RENDER_TEMPLATE_RESULT


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters=RENDER_TEMPLATE_LIST_PARAMS,
    input_context=RENDER_TEMPLATE_LIST_CONTEXT,
)
def test_render_template_list_input_success(
    template_engine: TemplateEngine,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    """Test RenderTemplate renders each list entry with the Template parameter."""
    template_engine.set_alerts_full_details(load_mock_data[ALERTS_FULL_DETAILS_KEY])

    RenderTemplate.main()

    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value == EXPECTED_RENDER_TEMPLATE_LIST_RESULT


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters=RENDER_TEMPLATE_CASE_DATA_PARAMS,
    input_context=RENDER_TEMPLATE_CASE_DATA_CONTEXT,
)
def test_render_template_include_case_data_success(
    template_engine: TemplateEngine,
    script_session: TemplateEngineSession,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    """Test RenderTemplate exposes the current alert events to the template."""
    template_engine.set_alerts_full_details(load_mock_data[ALERTS_FULL_DETAILS_KEY])

    RenderTemplate.main()

    assert script_session.request_history
    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value == EXPECTED_RENDER_TEMPLATE_CASE_DATA_RESULT


@pytest.mark.execution_scope("Alert")
@set_metadata(
    parameters=RENDER_TEMPLATE_UNSAFE_PARAMS,
    input_context=RENDER_TEMPLATE_UNSAFE_CONTEXT,
)
def test_render_template_blocks_unsafe_template(
    template_engine: TemplateEngine,
    load_mock_data: SingleJson,
    action_output: MockActionOutput,
) -> None:
    """Test RenderTemplate blocks a template that reaches Python internals."""
    template_engine.set_alerts_full_details(load_mock_data[ALERTS_FULL_DETAILS_KEY])

    with pytest.raises(SecurityError):
        RenderTemplate.main()

    assert action_output.results is None
