from __future__ import annotations

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import ListEntityRelations
from ..common import CONFIG_PATH
from ..core.product import Flare


class TestListEntityRelations:
    PARAMS = {
        "Entity ID": "048f75a1-603d-403e-b614-d75b908663a5",
        "Relation Types": "malware, actor",
        "Max Records To Return": "10",
    }

    @set_metadata(parameters=PARAMS, integration_config_file_path=CONFIG_PATH)
    def test_success(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListEntityRelations.main()

        assert len(flare.history) == 1
        req = flare.last
        assert req.method == "POST"
        assert req.path == "/firework/v4/entities/048f75a1-603d-403e-b614-d75b908663a5/relations"
        assert req.json == {
            "filters": {"types": ["malware", "actor"]},
            "size": 10,
        }
        assert action_output.results.json_output.json_result["count"] == 1
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True

    @set_metadata(
        parameters={
            "Entity ID": "048f75a1-603d-403e-b614-d75b908663a5",
            "Max Records To Return": "10",
        },
        integration_config_file_path=CONFIG_PATH,
    )
    def test_empty_types_filter(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListEntityRelations.main()

        assert flare.last.json == {"filters": {"types": []}, "size": 10}
        assert action_output.results.execution_state == ExecutionState.COMPLETED

    @set_metadata(parameters=PARAMS, integration_config_file_path=CONFIG_PATH)
    def test_api_failure(self, flare: Flare, action_output: MockActionOutput) -> None:
        with flare.fail_requests():
            ListEntityRelations.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False

    @set_metadata(parameters={"Entity ID": ""}, integration_config_file_path=CONFIG_PATH)
    def test_invalid_input(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListEntityRelations.main()

        assert flare.history == []
        assert action_output.results.execution_state == ExecutionState.FAILED

    @set_metadata(parameters=PARAMS, integration_config_file_path=CONFIG_PATH)
    def test_not_found(self, flare: Flare, action_output: MockActionOutput) -> None:
        flare.set_response(
            "POST",
            r"^/firework/v4/entities/048f75a1-603d-403e-b614-d75b908663a5/relations$",
            {"error": "missing"},
            404,
        )

        ListEntityRelations.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert "was not found" in action_output.results.output_message

    @set_metadata(
        parameters={**PARAMS, "Tenant ID": "99"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_unconfigured_tenant_is_rejected(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListEntityRelations.main()

        assert flare.history == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "not configured" in action_output.results.output_message
