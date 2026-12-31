from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from automatio.actions import ping
from automatio.tests.common import CONFIG_PATH

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from automatio.tests.core.product import Automatio
    from automatio.tests.core.session import AutomatioSession


@set_metadata(integration_config_file_path=CONFIG_PATH)
def test_ping_success(action_output: MockActionOutput, script_session: AutomatioSession) -> None:
    ping.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert "Successfully connected to the Automatio server" in action_output.results.output_message
    [record] = script_session.request_history
    assert record.request.kwargs["headers"]["Authorization"] == "Bearer <REPLACE_WITH_API_KEY>"


@set_metadata(integration_config_file_path=CONFIG_PATH)
def test_ping_refused_key(action_output: MockActionOutput, automatio: Automatio) -> None:
    automatio.refusal = (401, {"error": "Invalid API key"})

    ping.main()

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert action_output.results.result_value is False
    assert "Failed to connect to the Automatio server! Error is" in action_output.results.output_message
    assert "rejected the API key" in action_output.results.output_message
    assert "<REPLACE_WITH_API_KEY>" not in action_output.results.output_message
