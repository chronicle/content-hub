from __future__ import annotations

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from elliot_by_vision.actions import ping
from elliot_by_vision.tests.common import CONFIG_PATH
from elliot_by_vision.tests.core.product import Vision


class TestPing:
    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_success(self, action_output: MockActionOutput, vision: Vision) -> None:
        ping.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert "Successfully connected to the Elliot by Vision server" in action_output.results.output_message

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_rejected_key(self, action_output: MockActionOutput, vision: Vision) -> None:
        vision.auth_failure = True

        ping.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Failed to connect to the Elliot by Vision server!" in action_output.results.output_message
        assert "<REPLACE_WITH_API_KEY>" not in action_output.results.output_message
