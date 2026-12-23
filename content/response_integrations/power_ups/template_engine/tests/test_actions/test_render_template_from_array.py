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

from ...actions import RenderTemplateFromArray
from ..common import (
    EXPECTED_RENDER_FROM_ARRAY_RESULT,
    RENDER_FROM_ARRAY_PARAMS,
    RENDER_FROM_ARRAY_UNSAFE_PARAMS,
    SUCCESS_MESSAGE,
)

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput


@set_metadata(parameters=RENDER_FROM_ARRAY_PARAMS)
def test_render_template_from_array_success(action_output: MockActionOutput) -> None:
    """Test RenderTemplateFromArray joins rendered entries with prefix and suffix."""
    RenderTemplateFromArray.main()

    assert action_output.results is not None
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message == SUCCESS_MESSAGE
    assert action_output.results.result_value == EXPECTED_RENDER_FROM_ARRAY_RESULT


@set_metadata(parameters=RENDER_FROM_ARRAY_UNSAFE_PARAMS)
def test_render_template_from_array_blocks_unsafe_template(
    action_output: MockActionOutput,
) -> None:
    """Test RenderTemplateFromArray blocks a template that reaches Python internals."""
    with pytest.raises(SecurityError):
        RenderTemplateFromArray.main()

    assert action_output.results is None
