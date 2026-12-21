# Copyright 2026 VMRay GmbH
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

from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import unlock_reports_for_the_sample
from ..common import CONFIG_PATH

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

UNLOCK_PATH = r"/rest/sample/5/unlock_reports"


class TestUnlockReportsForTheSample:
    """Tests for the Unlock Reports for the Sample action."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": "5"})
    def test_unlock_reports_success(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Unlocking a sample with locked reports POSTs to the unlock endpoint and completes."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", UNLOCK_PATH, {"unlocked_analysis_ids": ["77", "88"]})

        unlock_reports_for_the_sample.main()

        assert script_session.request_history[-1].request.url.path == UNLOCK_PATH
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == "Reports successfully unlocked for sample 5"

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": "5"})
    def test_unlock_reports_success_with_integer_analysis_ids(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Integer analysis ids (as VMRay returns them) must not turn a successful unlock into a failure."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", UNLOCK_PATH, {"unlocked_analysis_ids": [77, 88]})

        unlock_reports_for_the_sample.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": "5"})
    def test_unlock_reports_success_when_nothing_was_locked(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """An empty list of unlocked analyses is still reported as success."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", UNLOCK_PATH, {"unlocked_analysis_ids": []})

        unlock_reports_for_the_sample.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == "Reports successfully unlocked for sample 5"

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": "5"})
    def test_unlock_reports_failure_when_sample_not_found(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 404 from the unlock endpoint is swallowed by the API layer and reported as a failure."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("POST", UNLOCK_PATH, status_code=404, message="Sample not found")

        unlock_reports_for_the_sample.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "Couldn't unlock reports for sample 5."

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": "5"})
    def test_unlock_reports_failure_when_response_lacks_unlocked_ids(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A response without unlocked_analysis_ids is treated as a failure."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", UNLOCK_PATH, {})

        unlock_reports_for_the_sample.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "Couldn't unlock reports for sample 5."

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": "5"})
    def test_unlock_reports_failure_when_healthcheck_fails(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing healthcheck fails the action before the unlock call and includes the error text."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        unlock_reports_for_the_sample.main()

        assert all(r.request.url.path != UNLOCK_PATH for r in script_session.request_history)
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith("Couldn't unlock reports for sample 5. Error:")
        assert "Invalid API key" in action_output.results.output_message
