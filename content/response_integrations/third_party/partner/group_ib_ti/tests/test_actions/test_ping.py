"""Characterisation tests for the Ping action."""

from __future__ import annotations

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import ping
from group_ib_ti.actions.ping import SUPPORTED_ROUTES

from ..common import CONFIG_PATH
from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession


class TestPing:
    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_returns_granted_collections(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        ping.main()

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert action_output.results.result_value is True
        # One call, to the admin endpoint, authenticated with the integration's credentials.
        (record,) = gib_session.request_history
        assert record.request.url.path == "/api/v2/user/granted_collections"
        assert gib_session.auth.username == "analyst@example.com"
        # TLS verification follows the integration setting (config.json says true).
        assert gib_session.verify is True
        # The grant list plus what this integration can use. "Supported" is what the 5.0 actions and connectors actually
        # call - the per-feed cap table, the WHOIS route and the scoring routes - not the retired mapping parser's table
        # (that table lacked ioc/primary, the one collection Enrich IoC reads, and still named the legacy ioc/common).
        result = action_output.results.json_output.json_result
        assert result["granted_collections"] == gib.granted_collections
        granted_names = {g["collection"] for g in gib.granted_collections}
        assert result["supported_collections"] == sorted(granted_names & SUPPORTED_ROUTES)
        assert "ioc/primary" in result["supported_collections"] and "utils/graph" in result["supported_collections"]
        assert "scoring/ip" in result["supported_collections"] and "scoring/domain" in result["supported_collections"]
        assert (
            "ioc/common" not in result["supported_collections"] and "ioc/common" not in result["mapped_but_not_granted"]
        )
        assert result["mapped_but_not_granted"] == sorted(SUPPORTED_ROUTES - granted_names)
        assert (
            "imc/incidents" in result["supported_collections"]
        )  # The IMC grant entry (a non-feed entry, like utils/graph)
        assert (
            len(result["supported_collections"]) == 37
        )  # the 33 feeds of the cap table + utils/graph + scoring/ip + scoring/domain + imc/incidents, all granted here
        assert "37 of the 37 routes" in action_output.results.output_message

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_a_route_the_integration_calls_but_the_account_lacks_is_listed_as_not_granted(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The 403 messages of the actions send the operator to Ping - so Ping must name the route they need.
        gib.granted_collections = [
            g for g in gib.granted_collections if g["collection"] not in ("ioc/primary", "utils/graph")
        ]

        ping.main()

        result = action_output.results.json_output.json_result
        assert result["mapped_but_not_granted"] == ["ioc/primary", "utils/graph"]
        assert "ioc/primary" not in result["supported_collections"]
        assert "35 of the 37 routes" in action_output.results.output_message

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_non_object_entries_in_the_grant_list_are_ignored_not_a_crash(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # `validate_response` checks only that the grant list is a list; a string or
        # null element made `entry.get` raise and Ping ended with "'str' object has no attribute 'get'".
        gib.granted_collections = ["ioc/primary", None, 7, *gib.granted_collections]

        ping.main()

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        result = action_output.results.json_output.json_result
        assert "ioc/primary" in result["supported_collections"] and "utils/graph" in result["supported_collections"]
        assert result["granted_collections"] == gib.granted_collections  # the raw list is echoed as the API sent it
        assert "37 of the 37 routes" in action_output.results.output_message

    @set_metadata(
        integration_config={
            "API login": "analyst@example.com",
            "API key": "test-api-key",
            "API URL": "https://tap.group-ib.com/api/v2/",
            "Verify SSL": "false",
        }
    )
    def test_verify_ssl_setting_reaches_the_http_session(
        self,
        action_output: MockActionOutput,
        gib_session: GroupIBTISession,
    ) -> None:
        ping.main()

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        # The setting used to be ignored (set_verify(True) was hard-coded).
        assert gib_session.verify is False

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_fails_on_bad_credentials(
        self,
        action_output: MockActionOutput,
        gib_session: GroupIBTISession,
    ) -> None:
        def unauthorized(request):
            from integration_testing.requests.response import MockResponse

            return MockResponse({"code": 401, "message": "Unauthorized"}, status_code=401)

        gib_session.routes["GET"]["/api/v2/user/granted_collections"] = unauthorized

        ping.main()

        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED


class TestLogs:
    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_neither_the_login_nor_the_key_reaches_the_log(
        self, caplog, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The API URL and the key length are enough for triage; the login is an identifier.
        with caplog.at_level("INFO"):
            ping.main()

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert "analyst@example.com" not in caplog.text and "test-api-key" not in caplog.text
        assert "tap.group-ib.com" in caplog.text
