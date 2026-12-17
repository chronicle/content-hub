from __future__ import annotations

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import GetEventAIInsights
from ..common import CONFIG_PATH
from ..core.product import Flare


class TestGetEventAIInsights:
    PARAMS = {"Event UID": "leaked_credential/stealer_logs/d20e90d6c6e4db7526efff7ec8e4c4dc"}

    @set_metadata(parameters=PARAMS, integration_config_file_path=CONFIG_PATH)
    def test_success(self, flare: Flare, action_output: MockActionOutput) -> None:
        GetEventAIInsights.main()

        assert len(flare.history) == 1
        req = flare.last
        assert req.method == "GET"
        assert req.path == (
            "/firework/v2/activities/leaked_credential/stealer_logs/"
            "d20e90d6c6e4db7526efff7ec8e4c4dc/ai_assistance"
        )
        assert req.params is None or req.params == {}
        assert "summary" in action_output.results.json_output.json_result
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True

    @set_metadata(parameters=PARAMS, integration_config_file_path=CONFIG_PATH)
    def test_api_failure(self, flare: Flare, action_output: MockActionOutput) -> None:
        with flare.fail_requests():
            GetEventAIInsights.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False

    @set_metadata(parameters=PARAMS, integration_config_file_path=CONFIG_PATH)
    def test_flare_api_error_message_is_surfaced(self, flare: Flare, action_output: MockActionOutput) -> None:
        flare.set_response(
            "GET",
            r"^/firework/v2/activities/[^/]+/[^/]+/[^/]+/ai_assistance$",
            {
                "error": {
                    "code": "AiAssistanceError.UNSUPPORTED_ACTIVITY_TYPE",
                    "message": "This activity type is not yet supported by the AI Assistant",
                    "data": None,
                }
            },
            400,
        )

        GetEventAIInsights.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "not yet supported by the AI Assistant" in action_output.results.output_message
        assert "AiAssistanceError.UNSUPPORTED_ACTIVITY_TYPE" in action_output.results.output_message

    @set_metadata(
        parameters={"Event UID": " "},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_invalid_input(self, flare: Flare, action_output: MockActionOutput) -> None:
        GetEventAIInsights.main()

        assert flare.history == []
        assert action_output.results.execution_state == ExecutionState.FAILED

    @set_metadata(
        parameters={"Event UID": "not-a-valid-uid"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_invalid_uid_shape(self, flare: Flare, action_output: MockActionOutput) -> None:
        GetEventAIInsights.main()

        assert flare.history == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "index/source/id" in action_output.results.output_message

    @set_metadata(parameters=PARAMS, integration_config_file_path=CONFIG_PATH)
    def test_not_found(self, flare: Flare, action_output: MockActionOutput) -> None:
        flare.set_response(
            "GET",
            r"^/firework/v2/activities/[^/]+/[^/]+/[^/]+/ai_assistance$",
            {"error": "missing"},
            404,
        )

        GetEventAIInsights.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert "was not found" in action_output.results.output_message

    @set_metadata(
        parameters={**PARAMS, "Tenant ID": "99"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_unconfigured_tenant_is_rejected(self, flare: Flare, action_output: MockActionOutput) -> None:
        GetEventAIInsights.main()

        assert flare.history == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "not configured" in action_output.results.output_message
