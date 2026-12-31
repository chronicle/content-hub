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

from ...actions import ping
from ..common import CONFIG_PATH

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession


class TestPing:
    """Tests for the Ping action."""

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_success(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A reachable VMRay server completes the action and returns True."""
        vmray.add_ok("GET", "/rest/system_info", {"version": "1.0"})

        ping.main()

        assert script_session.request_history[-1].request.url.path == "/rest/system_info"
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert "Successfully connected to the VMRay server" in action_output.results.output_message

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_failure_when_server_rejects_request(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """An HTTP error from VMRay fails the action and returns False."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        ping.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Failed to connect to the VMRay server" in action_output.results.output_message
        assert "Invalid API key" in action_output.results.output_message
