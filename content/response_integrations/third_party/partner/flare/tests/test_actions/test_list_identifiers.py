from __future__ import annotations

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import ListIdentifiers
from ..common import CONFIG_PATH
from ..core.product import Flare


class TestListIdentifiers:
    PARAMS = {"Type": "domain", "Status": "Active", "Max Records To Return": "5"}

    @set_metadata(parameters=PARAMS, integration_config_file_path=CONFIG_PATH)
    def test_success(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListIdentifiers.main()

        assert len(flare.history) == 1
        req = flare.last
        assert req.method == "GET"
        assert req.path == "/firework/v4/identifiers/"
        assert req.params == {
            "size": 5,
            "order_by": "id",
            "is_disabled": False,
            "types": ["domain"],
        }
        assert action_output.results.json_output.json_result["count"] == 1
        assert action_output.results.json_output.json_result["is_disabled"] is False
        assert action_output.results.json_output.json_result["types"] == ["domain"]
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True

    @set_metadata(
        parameters={"Type": '["domain","secret"]', "Status": "Active", "Max Records To Return": "5"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_multiple_types(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListIdentifiers.main()

        assert flare.last.params == {
            "size": 5,
            "order_by": "id",
            "is_disabled": False,
            "types": ["domain", "secret"],
        }
        assert action_output.results.json_output.json_result["types"] == ["domain", "secret"]
        assert action_output.results.execution_state == ExecutionState.COMPLETED

    @set_metadata(
        parameters={"Type": "domain,secret", "Status": "Active", "Max Records To Return": "5"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_csv_types(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListIdentifiers.main()

        assert flare.last.params["types"] == ["domain", "secret"]
        assert action_output.results.execution_state == ExecutionState.COMPLETED

    @set_metadata(
        parameters={"Status": "Inactive", "Max Records To Return": "20"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_inactive_sends_is_disabled_true(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListIdentifiers.main()

        assert flare.last.params == {
            "size": 20,
            "order_by": "id",
            "is_disabled": True,
        }
        assert action_output.results.json_output.json_result["is_disabled"] is True
        assert action_output.results.execution_state == ExecutionState.COMPLETED

    @set_metadata(
        parameters={"Type": "All", "Status": "All", "Max Records To Return": "20"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_all_omits_is_disabled_and_types(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListIdentifiers.main()

        assert flare.last.params == {"size": 20, "order_by": "id"}
        assert "is_disabled" not in flare.last.params
        assert "types" not in flare.last.params
        assert action_output.results.json_output.json_result["is_disabled"] is None
        assert action_output.results.json_output.json_result["types"] is None
        assert action_output.results.execution_state == ExecutionState.COMPLETED

    @set_metadata(
        parameters={"Type": "not_a_type", "Status": "All", "Max Records To Return": "20"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_invalid_type(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListIdentifiers.main()

        assert flare.history == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "Unsupported Type" in action_output.results.output_message

    @set_metadata(parameters=PARAMS, integration_config_file_path=CONFIG_PATH)
    def test_api_failure(self, flare: Flare, action_output: MockActionOutput) -> None:
        with flare.fail_requests():
            ListIdentifiers.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False

    @set_metadata(
        parameters={"Max Records To Return": "abc"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_invalid_input(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListIdentifiers.main()

        assert flare.history == []
        assert action_output.results.execution_state == ExecutionState.FAILED

    @set_metadata(
        parameters={**PARAMS, "Tenant ID": "99"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_unconfigured_tenant_is_rejected(self, flare: Flare, action_output: MockActionOutput) -> None:
        ListIdentifiers.main()

        assert flare.history == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "not configured" in action_output.results.output_message

    @set_metadata(
        parameters={"Status": "Active", "Max Records To Return": "150"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_cursor_pagination(self, flare: Flare, action_output: MockActionOutput) -> None:
        full_page = {"items": [{"id": str(i)} for i in range(100)], "next": "cursor-1"}
        short_page = {"items": [{"id": str(i)} for i in range(100, 130)], "next": None}
        flare.set_pages("GET", r"^/firework/v4/identifiers/$", [full_page, short_page])

        ListIdentifiers.main()

        assert len(flare.history) == 2
        assert flare.history[0].params == {
            "size": 100,
            "order_by": "id",
            "is_disabled": False,
        }
        assert flare.history[1].params == {
            "size": 50,
            "order_by": "id",
            "is_disabled": False,
            "from": "cursor-1",
        }
        assert action_output.results.json_output.json_result["count"] == 130

    @set_metadata(
        parameters={"Status": "Active", "Max Records To Return": "5"},
        integration_config_file_path=CONFIG_PATH,
    )
    def test_result_is_capped(self, flare: Flare, action_output: MockActionOutput) -> None:
        flare.set_response(
            "GET",
            r"^/firework/v4/identifiers/$",
            {"items": [{"id": str(i)} for i in range(5)], "next": None},
        )

        ListIdentifiers.main()

        assert len(flare.history) == 1
        assert action_output.results.json_output.json_result["count"] == 5
