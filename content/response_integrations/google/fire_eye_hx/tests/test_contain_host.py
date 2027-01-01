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

import unittest
from unittest.mock import MagicMock, PropertyMock, patch

import pytest
import requests

from ..actions import ContainHost as contain_host_module
from ..core.FireEyeHXManager import FireEyeHXManagerError, FireEyeHXNotFoundError
from .common import get_summary_lines, make_entity, run_action


class TestContainHost(unittest.TestCase):
    @patch.object(contain_host_module, "FireEyeHXManager")
    @patch.object(contain_host_module, "extract_action_param")
    @patch.object(contain_host_module, "extract_configuration_param")
    @patch.object(contain_host_module, "SiemplifyAction")
    def test_contain_host_by_agent_id_success(
        self,
        mock_siemplify_action,
        mock_extract_config,
        mock_extract_action,
        mock_manager_cls,
    ) -> None:
        mock_siemplify = mock_siemplify_action.return_value
        mock_manager = mock_manager_cls.return_value

        mock_host = MagicMock()
        mock_host.raw_data = {"_id": "test-agent-123", "hostname": "TEST-HOST"}
        mock_manager.get_host_by_agent_id.return_value = mock_host

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "Agent Id":
                return "test-agent-123"
            if param_name == "Approve Containment":
                return False
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        contain_host_module.main()

        mock_manager.contain_host_by_id.assert_called_once_with("test-agent-123", approve=False)
        mock_siemplify.result.add_result_json.assert_called_once()
        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert "test-agent-123" in json_result["operation_results"]
        assert json_result["operation_results"]["test-agent-123"]["result"] == "success"
        assert json_result["operation_results"]["test-agent-123"]["status"] == "contained"
        assert json_result["device_metadata"] == {"_id": "test-agent-123", "hostname": "TEST-HOST"}
        mock_siemplify.end.assert_called_once_with(
            "Successfully created contain host task for Agent ID: test-agent-123",
            "true",
            0,
        )

    @patch.object(contain_host_module, "FireEyeHXManager")
    @patch.object(contain_host_module, "extract_action_param")
    @patch.object(contain_host_module, "extract_configuration_param")
    @patch.object(contain_host_module, "SiemplifyAction")
    def test_contain_host_by_agent_id_failure(
        self,
        mock_siemplify_action,
        mock_extract_config,
        mock_extract_action,
        mock_manager_cls,
    ) -> None:
        mock_siemplify = mock_siemplify_action.return_value
        mock_manager = mock_manager_cls.return_value
        mock_manager.get_host_by_agent_id.side_effect = Exception("Not found")
        mock_manager.contain_host_by_id.side_effect = Exception("API error")

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "Agent Id":
                return "test-agent-123"
            if param_name == "Approve Containment":
                return False
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        contain_host_module.main()

        mock_siemplify.result.add_result_json.assert_called_once()
        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert "test-agent-123" in json_result["operation_results"]
        assert json_result["operation_results"]["test-agent-123"]["result"] == "failure"
        assert json_result["operation_results"]["test-agent-123"]["status"] == "failed"
        mock_siemplify.end.assert_called_once_with(
            "Failed to contain host with Agent ID: test-agent-123. Error: API error",
            "false",
            2,
        )

    @patch.object(contain_host_module, "FireEyeHXManager")
    @patch.object(contain_host_module, "extract_action_param")
    @patch.object(contain_host_module, "extract_configuration_param")
    @patch.object(contain_host_module, "SiemplifyAction")
    def test_contain_host_by_entities_success(
        self,
        mock_siemplify_action,
        mock_extract_config,
        mock_extract_action,
        mock_manager_cls,
    ) -> None:
        mock_siemplify = mock_siemplify_action.return_value
        mock_manager = mock_manager_cls.return_value

        mock_entity = MagicMock()
        mock_entity.identifier = "TEST-ENDPOINT-01"
        mock_entity.entity_type = "HOSTNAME"
        mock_siemplify.target_entities = [mock_entity]
        mock_siemplify.execution_deadline_unix_time_ms = 9999999999999

        mock_host = MagicMock()
        mock_host._id = "agent-entity-456"
        mock_host.last_poll_timestamp = 1000
        mock_host.raw_data = {"_id": "agent-entity-456", "hostname": "TEST-ENDPOINT-01"}
        mock_manager.get_hosts.return_value = [mock_host]

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "Agent Id":
                return ""
            if param_name == "Approve Containment":
                return True
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        contain_host_module.main()

        mock_manager.contain_host_by_id.assert_called_once_with("agent-entity-456", approve=True)
        mock_siemplify.result.add_result_json.assert_called_once()
        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert "TEST-ENDPOINT-01" in json_result["operation_results"]
        assert json_result["operation_results"]["TEST-ENDPOINT-01"]["result"] == "success"
        assert json_result["operation_results"]["TEST-ENDPOINT-01"]["status"] == "contained"
        mock_siemplify.end.assert_called_once()


class TestContainHostSummary(unittest.TestCase):
    """Tests for the failure reason and the summary line of Contain Host."""

    def test_agent_id_not_found(self) -> None:
        """Verifies ENDPOINT_NOT_FOUND in the failure entry and the summary line for an unknown agent ID."""
        error = FireEyeHXNotFoundError("Unable to contain host bad: Host not found", 404, "ENDPOINT_NOT_FOUND")

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.contain_host_by_id.side_effect = error

        mock_siemplify = run_action(contain_host_module, {"Agent Id": "bad"}, setup)

        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert json_result["operation_results"]["bad"]["error_type"] == "ENDPOINT_NOT_FOUND"
        assert json_result["operation_results"]["bad"]["reason"] == str(error)
        mock_siemplify.end.assert_called_once_with(
            f"Failed to contain host with Agent ID: bad. Error: {error}",
            "false",
            2,
        )
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["outcome"] == "FAILURE"
        assert summary["error_type"] == "ENDPOINT_NOT_FOUND"
        assert summary["execution_state"] == "FAILED"
        assert summary["targets"] == "1"

    def test_entities_partial_success(self) -> None:
        """Verifies the error type of each failed entity and a PARTIAL_SUCCESS summary line."""
        host = MagicMock(_id="agent-1", last_poll_timestamp=1, raw_data={})
        entities = [
            make_entity("found", "HOSTNAME"),
            make_entity("missing", "HOSTNAME"),
            make_entity("10.0.0.1", "ADDRESS"),
            make_entity("user", "USERUNIQNAME"),
        ]

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.get_hosts.side_effect = [[host], []]
            mock_manager.get_hosts_by_ip.side_effect = requests.ConnectionError("refused")

        mock_siemplify = run_action(contain_host_module, {"Agent Id": ""}, setup, entities)

        results = mock_siemplify.result.add_result_json.call_args[0][0]["operation_results"]
        assert "error_type" not in results["found"]
        assert results["missing"]["error_type"] == "ENDPOINT_NOT_FOUND"
        assert results["10.0.0.1"]["error_type"] == "CONNECTION_ERROR"
        assert mock_siemplify.end.call_args[0][1:] == ("true", 0)
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["outcome"] == "PARTIAL_SUCCESS"
        assert summary["error_type"] == "CONNECTION_ERROR"
        assert (summary["targets"], summary["failed"], summary["skipped"]) == ("3", "2", "1")

    def test_no_supported_entities(self) -> None:
        """Verify a zero-target INVALID_INPUT line with skipped=1 when only unsupported entities are passed."""
        mock_siemplify = run_action(
            contain_host_module,
            {"Agent Id": ""},
            lambda mock_manager: None,
            [make_entity("user", "USERUNIQNAME")],
        )

        mock_siemplify.end.assert_called_once_with("No tasks were created.", "false", 0)
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "INVALID_INPUT"
        assert (summary["targets"], summary["failed"], summary["skipped"]) == ("0", "0", "1")

    def test_agent_id_overrides_unsupported_entities(self) -> None:
        """Verify explicit Agent Id overrides target entities and sets skipped to 0."""
        mock_siemplify = run_action(
            contain_host_module,
            {"Agent Id": "agent-1"},
            lambda mock_manager: None,
            [make_entity("user", "USERUNIQNAME")],
        )

        [summary] = get_summary_lines(mock_siemplify)
        assert (summary["outcome"], summary["targets"], summary["failed"], summary["skipped"]) == (
            "SUCCESS",
            "1",
            "0",
            "0",
        )

    def test_setup_error_preserves_targets_and_skipped(self) -> None:
        """Verify setup error marks in-scope targets failed while keeping unsupported entities skipped."""
        entities = [make_entity("host-1", "HOSTNAME"), make_entity("user", "USERUNIQNAME")]
        with (
            patch.object(contain_host_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(contain_host_module, "extract_configuration_param"),
            patch.object(contain_host_module, "extract_action_param", return_value=""),
            patch.object(contain_host_module, "FireEyeHXManager", side_effect=requests.ConnectionError("refused")),
        ):
            mock_siemplify_action.return_value.target_entities = entities
            contain_host_module.main()

        [summary] = get_summary_lines(mock_siemplify_action.return_value)
        assert (summary["targets"], summary["failed"], summary["skipped"]) == ("1", "1", "1")

        with (
            patch.object(contain_host_module, "SiemplifyAction") as mock_override_action,
            patch.object(contain_host_module, "extract_configuration_param"),
            patch.object(
                contain_host_module,
                "extract_action_param",
                side_effect=lambda siemplify, param_name, **kwargs: "agent-1" if param_name == "Agent Id" else False,
            ),
            patch.object(contain_host_module, "FireEyeHXManager", side_effect=requests.ConnectionError("refused")),
        ):
            mock_override_action.return_value.target_entities = entities
            contain_host_module.main()

        [override_summary] = get_summary_lines(mock_override_action.return_value)
        assert (override_summary["targets"], override_summary["failed"], override_summary["skipped"]) == ("1", "1", "0")

    def test_timeout_reports_pending_targets(self) -> None:
        """Verifies that entities not processed before the deadline count as TIMEOUT failures."""
        with patch.object(contain_host_module, "unix_now", return_value=99999999999999):
            mock_siemplify = run_action(
                contain_host_module,
                {"Agent Id": ""},
                lambda mock_manager: None,
                [make_entity("host-1", "HOSTNAME")],
            )

        assert mock_siemplify.end.call_args[0][1:] == ("false", 3)
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "TIMEOUT"
        assert summary["execution_state"] == "TIMEDOUT"
        assert summary["failed"] == "1"

    def test_setup_error_skips_logout(self) -> None:
        """Verifies that a failed login does not call logout on a missing manager."""
        with (
            patch.object(contain_host_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(contain_host_module, "extract_configuration_param"),
            patch.object(contain_host_module, "extract_action_param"),
            patch.object(contain_host_module, "FireEyeHXManager", side_effect=requests.ConnectionError("refused")),
        ):
            contain_host_module.main()

        mock_siemplify = mock_siemplify_action.return_value
        mock_siemplify.end.assert_called_once_with("Failed to execute action! Error is refused", "false", 2)
        mock_siemplify.LOGGER.exception.assert_called_once_with("Failed to execute action! Error is refused")
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "CONNECTION_ERROR"
        assert summary["exc_type"] == "ConnectionError"

    def test_agent_id_fills_exc_type_and_http_status(self) -> None:
        """Populates exc_type and http_status from the caught agent-id containment exception."""
        error = FireEyeHXNotFoundError("Unable to contain host bad: Host not found", 404, "ENDPOINT_NOT_FOUND")
        mock_siemplify = run_action(
            contain_host_module,
            {"Agent Id": "bad"},
            lambda mock_manager: setattr(mock_manager.contain_host_by_id, "side_effect", error),
        )

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "ENDPOINT_NOT_FOUND"
        assert summary["exc_type"] == "FireEyeHXNotFoundError"
        assert summary["http_status"] == "404"

    def test_entity_exception_fills_exc_type_and_http_status(self) -> None:
        """Populates exc_type and http_status from the caught entity containment exception."""
        error = FireEyeHXManagerError("forbidden", status_code=403)
        mock_siemplify = run_action(
            contain_host_module,
            {"Agent Id": ""},
            lambda mock_manager: setattr(mock_manager.get_hosts, "side_effect", error),
            [make_entity("host-1", "HOSTNAME")],
        )

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "PERMISSION_DENIED"
        assert summary["exc_type"] == "FireEyeHXManagerError"
        assert summary["http_status"] == "403"

    def test_entity_not_found_stays_none(self) -> None:
        """Keeps exc_type and http_status NONE when host lookup returns empty list."""
        mock_siemplify = run_action(
            contain_host_module,
            {"Agent Id": ""},
            lambda mock_manager: setattr(mock_manager.get_hosts, "return_value", []),
            [make_entity("host-1", "HOSTNAME")],
        )

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "ENDPOINT_NOT_FOUND"
        assert summary["exc_type"] == "NONE"
        assert summary["http_status"] == "NONE"

    def test_swallowed_get_host_error_does_not_leak(self) -> None:
        """Does not record the ignored get_host_by_agent_id lookup failure."""
        mock_siemplify = run_action(
            contain_host_module,
            {"Agent Id": "agent-1"},
            lambda mock_manager: setattr(
                mock_manager.get_host_by_agent_id,
                "side_effect",
                FireEyeHXManagerError("ignored", status_code=500),
            ),
        )

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["outcome"] == "SUCCESS"
        assert summary["exc_type"] == "NONE"
        assert summary["http_status"] == "NONE"

    def test_run_ending_error_beats_recorded_endpoint_failure(self) -> None:
        """Reports exc_type and http_status from a run-ending exception over endpoint failures."""
        entity_error = FireEyeHXManagerError("forbidden", status_code=403)
        run_error = requests.ConnectionError("result write failed")

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.contain_host_by_id.side_effect = entity_error

        with (
            patch.object(contain_host_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(contain_host_module, "extract_configuration_param"),
            patch.object(
                contain_host_module,
                "extract_action_param",
                side_effect=lambda siemplify, param_name, **kwargs: "agent-1" if param_name == "Agent Id" else False,
            ),
            patch.object(contain_host_module, "FireEyeHXManager") as mock_manager_cls,
        ):
            mock_siemplify = mock_siemplify_action.return_value
            mock_siemplify.target_entities = []
            mock_siemplify.result.add_result_json.side_effect = run_error
            setup(mock_manager_cls.return_value)
            contain_host_module.main()

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "PERMISSION_DENIED"
        assert summary["exc_type"] == "ConnectionError"
        assert summary["http_status"] == "NONE"

    def test_repeated_key_500_then_success_plus_peer_502_reports_502(self) -> None:
        """Reports surviving peer 502 after repeated key recovers from 500 to success."""
        host = MagicMock(_id="agent-a", last_poll_timestamp=1, raw_data={})
        entities = [
            make_entity("entity-a", "HOSTNAME"),
            make_entity("entity-a", "HOSTNAME"),
            make_entity("entity-b", "HOSTNAME"),
        ]

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.get_hosts.side_effect = [
                FireEyeHXManagerError("first", status_code=500),
                [host],
                FireEyeHXManagerError("peer", status_code=502),
            ]

        mock_siemplify = run_action(contain_host_module, {"Agent Id": ""}, setup, entities)

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["outcome"] == "PARTIAL_SUCCESS"
        assert summary["error_type"] == "VENDOR_ERROR"
        assert summary["exc_type"] == "FireEyeHXManagerError"
        assert summary["http_status"] == "502"

    def test_repeated_key_500_then_502_reports_502(self) -> None:
        """Reports latest 502 when the same key fails with 500 then 502."""
        entities = [
            make_entity("entity-a", "HOSTNAME"),
            make_entity("entity-a", "HOSTNAME"),
        ]

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.get_hosts.side_effect = [
                FireEyeHXManagerError("first", status_code=500),
                FireEyeHXManagerError("second", status_code=502),
            ]

        mock_siemplify = run_action(contain_host_module, {"Agent Id": ""}, setup, entities)

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "VENDOR_ERROR"
        assert summary["exc_type"] == "FireEyeHXManagerError"
        assert summary["http_status"] == "502"

    def test_two_different_keys_both_failed_reports_first_written(self) -> None:
        """Reports first-written 500 when two distinct keys both remain failed."""
        entities = [
            make_entity("entity-a", "HOSTNAME"),
            make_entity("entity-b", "HOSTNAME"),
        ]

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.get_hosts.side_effect = [
                FireEyeHXManagerError("first", status_code=500),
                FireEyeHXManagerError("second", status_code=502),
            ]

        mock_siemplify = run_action(contain_host_module, {"Agent Id": ""}, setup, entities)

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "VENDOR_ERROR"
        assert summary["exc_type"] == "FireEyeHXManagerError"
        assert summary["http_status"] == "500"


class TestContainHostSetupGuard(unittest.TestCase):
    """Tests for pre-try parameter guards in Contain Host."""

    def _run_with_real_extractors(
        self,
        config: dict[str, object],
        params: dict[str, object],
        entities: list[MagicMock] | None = None,
        logger_side_effect: Exception | None = None,
    ) -> tuple[MagicMock, Exception]:
        with (
            patch.object(contain_host_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(contain_host_module, "FireEyeHXManager") as mock_manager_cls,
        ):
            mock_siemplify = mock_siemplify_action.return_value
            mock_siemplify.get_configuration.return_value = config
            mock_siemplify.parameters = params
            selected_entities = entities if entities is not None else [make_entity("h", "HOSTNAME")]
            mock_siemplify.target_entities = selected_entities
            mock_siemplify.target_entity_ids = [(e.identifier, e.entity_type) for e in selected_entities]
            if logger_side_effect is not None:
                mock_siemplify.LOGGER.info.side_effect = logger_side_effect
            with pytest.raises(Exception) as raised:
                contain_host_module.main()
            mock_manager_cls.assert_not_called()
            mock_siemplify.end.assert_not_called()
        return mock_siemplify, raised.value

    def test_mandatory_settings_missing_and_empty(self) -> None:
        """Logs CONFIGURATION_ERROR and re-raises when API Root, Username, or Password is missing or empty."""
        base = {"API Root": "https://hx.example.com", "Username": "u", "Password": "p"}
        for name in ("API Root", "Username", "Password"):
            for value_mode in ("missing", "empty"):
                config = dict(base)
                if value_mode == "missing":
                    config.pop(name)
                else:
                    config[name] = ""
                with self.subTest(param=name, mode=value_mode):
                    mock_siemplify, raised = self._run_with_real_extractors(config, {})
                    assert str(raised) == f"Missing mandatory parameter {name}"
                    [summary] = get_summary_lines(mock_siemplify)
                    assert summary["outcome"] == "FAILURE"
                    assert summary["error_type"] == "CONFIGURATION_ERROR"
                    assert summary["execution_state"] == "FAILED"
                    assert summary["exc_type"] == "Exception"
                    assert summary["http_status"] == "NONE"

    def test_optional_verify_ssl_and_inputs_report_expected_types(self) -> None:
        """Guards Verify SSL as CONFIGURATION_ERROR and action inputs as INVALID_INPUT."""
        base = {"API Root": "https://hx.example.com", "Username": "u", "Password": "p"}
        mock_ssl, raised_ssl = self._run_with_real_extractors({**base, "Verify SSL": "maybe"}, {})
        assert "Verify SSL" in str(raised_ssl)
        assert get_summary_lines(mock_ssl)[0]["error_type"] == "CONFIGURATION_ERROR"

        mock_approve, raised_approve = self._run_with_real_extractors(
            base,
            {"Agent Id": "agent-1", "Approve Containment": "maybe"},
            entities=[make_entity("u", "USERUNIQNAME")],
        )
        assert "Approve Containment" in str(raised_approve)
        [approve_summary] = get_summary_lines(mock_approve)
        assert approve_summary["error_type"] == "INVALID_INPUT"
        assert (approve_summary["targets"], approve_summary["failed"], approve_summary["skipped"]) == ("1", "1", "0")

    def test_first_bad_parameter_wins_and_agent_id_error_is_invalid_input(self) -> None:
        """Preserves original read order when multiple parameters are invalid."""
        bad_config = {"API Root": "https://hx.example.com", "Username": "u", "Password": "p", "Verify SSL": "maybe"}
        mock_siemplify, raised = self._run_with_real_extractors(
            bad_config,
            {"Approve Containment": "maybe"},
        )
        assert "Verify SSL" in str(raised)
        assert get_summary_lines(mock_siemplify)[0]["error_type"] == "CONFIGURATION_ERROR"

        with (
            patch.object(contain_host_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(contain_host_module, "extract_configuration_param", return_value="ok"),
            patch.object(
                contain_host_module,
                "extract_action_param",
                side_effect=RuntimeError("agent id read failed"),
            ),
        ):
            mock_siemplify_action.return_value.target_entities = [make_entity("h", "HOSTNAME")]
            with pytest.raises(RuntimeError, match="agent id read failed"):
                contain_host_module.main()
        assert get_summary_lines(mock_siemplify_action.return_value)[0]["error_type"] == "INVALID_INPUT"

    def test_failing_summary_logger_still_reraises_original(self) -> None:
        """Re-raises the original parameter error even when the summary logger fails."""

        def fail_summary(message: str) -> None:
            if message.startswith("ACTION_RESULT_SUMMARY"):
                raise RuntimeError("logger broken")

        mock_siemplify, raised = self._run_with_real_extractors(
            {"Username": "u", "Password": "p"},
            {},
            logger_side_effect=fail_summary,
        )
        assert str(raised) == "Missing mandatory parameter API Root"
        mock_siemplify.LOGGER.warn.assert_called_once()

    def test_base_exception_is_not_guarded(self) -> None:
        """Does not catch or log BaseException subclasses such as KeyboardInterrupt."""
        with (
            patch.object(contain_host_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(contain_host_module, "extract_configuration_param", side_effect=KeyboardInterrupt()),
        ):
            with pytest.raises(KeyboardInterrupt):
                contain_host_module.main()
        assert get_summary_lines(mock_siemplify_action.return_value) == []

    def test_setup_guard_does_not_lazy_load_target_entities(self) -> None:
        """Never touches target_entities or _load_target_entities on setup failure."""
        cases = (
            ("tuples", [("entity-a", "HOSTNAME"), ("user-a", "USERUNIQNAME")], "1", "1"),
            ("legacy_strings", ["legacy-a", "legacy-b"], "2", "0"),
            ("missing_attr", None, "0", "0"),
        )
        for label, raw_ids, expected_targets, expected_skipped in cases:
            with self.subTest(case=label):

                class GuardedAction:
                    def __init__(self) -> None:
                        self.LOGGER = MagicMock()
                        self.get_configuration = MagicMock(return_value={"Username": "u", "Password": "p"})
                        self.parameters: dict[str, object] = {}
                        self.end = MagicMock()
                        if raw_ids is not None:
                            self.target_entity_ids = raw_ids

                    def _load_target_entities(self) -> None:
                        raise AssertionError("_load_target_entities must not be called")

                    @property
                    def target_entities(self) -> list[MagicMock]:
                        raise AssertionError("target_entities must not be accessed")

                guarded = GuardedAction()
                with (
                    patch.object(
                        GuardedAction,
                        "target_entities",
                        new_callable=PropertyMock,
                        side_effect=AssertionError("target_entities must not be accessed"),
                    ) as mock_target_entities,
                    patch.object(
                        guarded,
                        "_load_target_entities",
                        side_effect=AssertionError("_load_target_entities must not be called"),
                    ) as mock_load,
                    patch.object(contain_host_module, "SiemplifyAction", return_value=guarded),
                ):
                    with pytest.raises(Exception, match="^Missing mandatory parameter API Root$"):
                        contain_host_module.main()
                    assert mock_target_entities.call_count == 0
                    assert mock_load.call_count == 0
                [summary] = get_summary_lines(guarded)
                assert summary["error_type"] == "CONFIGURATION_ERROR"
                assert (summary["targets"], summary["failed"], summary["skipped"]) == (
                    expected_targets,
                    expected_targets,
                    expected_skipped,
                )


if __name__ == "__main__":
    unittest.main()
