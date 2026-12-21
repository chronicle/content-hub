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

from ..actions import CancelHostContain as cancel_host_module
from ..core.FireEyeHXManager import FireEyeHXManagerError
from .common import get_summary_lines, make_entity, run_action


class TestCancelHostContain(unittest.TestCase):
    @patch.object(cancel_host_module, "FireEyeHXManager")
    @patch.object(cancel_host_module, "extract_action_param")
    @patch.object(cancel_host_module, "extract_configuration_param")
    @patch.object(cancel_host_module, "SiemplifyAction")
    def test_cancel_host_contain_by_agent_id_success(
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
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        cancel_host_module.main()

        mock_manager.cancel_containment_by_id.assert_called_once_with("test-agent-123")
        mock_siemplify.result.add_result_json.assert_called_once()
        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert "test-agent-123" in json_result["operation_results"]
        assert json_result["operation_results"]["test-agent-123"]["result"] == "success"
        assert json_result["operation_results"]["test-agent-123"]["status"] == "uncontained"
        assert json_result["device_metadata"] == {"_id": "test-agent-123", "hostname": "TEST-HOST"}
        mock_siemplify.end.assert_called_once_with(
            "Successfully created cancel contain host task for Agent ID: test-agent-123",
            "true",
            0,
        )

    @patch.object(cancel_host_module, "FireEyeHXManager")
    @patch.object(cancel_host_module, "extract_action_param")
    @patch.object(cancel_host_module, "extract_configuration_param")
    @patch.object(cancel_host_module, "SiemplifyAction")
    def test_cancel_host_contain_by_agent_id_failure(
        self,
        mock_siemplify_action,
        mock_extract_config,
        mock_extract_action,
        mock_manager_cls,
    ) -> None:
        mock_siemplify = mock_siemplify_action.return_value
        mock_manager = mock_manager_cls.return_value
        mock_manager.get_host_by_agent_id.side_effect = Exception("Not found")
        mock_manager.cancel_containment_by_id.side_effect = Exception("API error")

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "Agent Id":
                return "test-agent-123"
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        cancel_host_module.main()

        mock_siemplify.result.add_result_json.assert_called_once()
        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert "test-agent-123" in json_result["operation_results"]
        assert json_result["operation_results"]["test-agent-123"]["result"] == "failure"
        assert json_result["operation_results"]["test-agent-123"]["status"] == "failed"
        mock_siemplify.end.assert_called_once_with(
            "Failed to cancel contain host with Agent ID: test-agent-123. Error: API error",
            "false",
            2,
        )

    @patch.object(cancel_host_module, "FireEyeHXManager")
    @patch.object(cancel_host_module, "extract_action_param")
    @patch.object(cancel_host_module, "extract_configuration_param")
    @patch.object(cancel_host_module, "SiemplifyAction")
    def test_cancel_host_contain_by_entities_success(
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
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        cancel_host_module.main()

        mock_manager.cancel_containment_by_id.assert_called_once_with("agent-entity-456")
        mock_siemplify.result.add_result_json.assert_called_once()
        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert "TEST-ENDPOINT-01" in json_result["operation_results"]
        assert json_result["operation_results"]["TEST-ENDPOINT-01"]["result"] == "success"
        assert json_result["operation_results"]["TEST-ENDPOINT-01"]["status"] == "uncontained"
        mock_siemplify.end.assert_called_once()


class TestCancelHostContainSummary(unittest.TestCase):
    """Tests for the failure reason and the summary line of Cancel Host Contain."""

    def test_agent_id_permission_denied(self) -> None:
        """Verifies PERMISSION_DENIED in the failure entry and the summary line."""
        error = FireEyeHXManagerError("Unable to cancel containment for host a: Forbidden", 403)

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.cancel_containment_by_id.side_effect = error

        mock_siemplify = run_action(cancel_host_module, {"Agent Id": "a"}, setup)

        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert json_result["operation_results"]["a"]["error_type"] == "PERMISSION_DENIED"
        mock_siemplify.end.assert_called_once_with(
            f"Failed to cancel contain host with Agent ID: a. Error: {error}",
            "false",
            2,
        )
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "PERMISSION_DENIED"
        assert summary["exc_type"] == "FireEyeHXManagerError"
        assert summary["http_status"] == "403"

    def test_entity_host_not_found(self) -> None:
        """Verifies ENDPOINT_NOT_FOUND for an entity without a matching host."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.get_hosts.return_value = []

        mock_siemplify = run_action(cancel_host_module, {"Agent Id": ""}, setup, [make_entity("h", "HOSTNAME")])

        results = mock_siemplify.result.add_result_json.call_args[0][0]["operation_results"]
        assert results["h"]["error_type"] == "ENDPOINT_NOT_FOUND"
        assert mock_siemplify.end.call_args[0][1:] == ("false", 0)
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["outcome"] == "FAILURE"
        assert summary["error_type"] == "ENDPOINT_NOT_FOUND"
        assert summary["execution_state"] == "COMPLETED"

    def test_success_line(self) -> None:
        """Verifies a SUCCESS summary line for a cancelled containment."""
        mock_siemplify = run_action(cancel_host_module, {"Agent Id": "a"}, lambda mock_manager: None)

        [summary] = get_summary_lines(mock_siemplify)
        assert (summary["outcome"], summary["error_type"], summary["targets"]) == ("SUCCESS", "NONE", "1")

    def test_setup_error_skips_logout(self) -> None:
        """Verifies that a failed login does not call logout on a missing manager."""
        with (
            patch.object(cancel_host_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(cancel_host_module, "extract_configuration_param"),
            patch.object(cancel_host_module, "extract_action_param"),
            patch.object(cancel_host_module, "FireEyeHXManager", side_effect=FireEyeHXManagerError("x", 401)),
        ):
            cancel_host_module.main()

        mock_siemplify = mock_siemplify_action.return_value
        mock_siemplify.LOGGER.exception.assert_called_once_with("Failed to execute action! Error is x")
        assert get_summary_lines(mock_siemplify)[0]["error_type"] == "AUTHENTICATION_FAILED"

    def test_only_unsupported_entity_reports_skipped(self) -> None:
        """Verify unsupported entities report skipped=1 when no Agent Id is provided."""
        mock_siemplify = run_action(
            cancel_host_module,
            {"Agent Id": ""},
            lambda mock_manager: None,
            [make_entity("user", "USERUNIQNAME")],
        )

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "INVALID_INPUT"
        assert (summary["targets"], summary["failed"], summary["skipped"]) == ("0", "0", "1")

    def test_unsupported_entity_skipped_vs_agent_id_override(self) -> None:
        """Verify unsupported entities increment skipped unless Agent Id overrides target entities."""
        host = MagicMock(_id="agent-1", last_poll_timestamp=1, raw_data={})
        entities = [make_entity("host-1", "HOSTNAME"), make_entity("user", "USERUNIQNAME")]

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.get_hosts.return_value = [host]

        entity_run = run_action(cancel_host_module, {"Agent Id": ""}, setup, entities)
        override_run = run_action(cancel_host_module, {"Agent Id": "a"}, lambda mock_manager: None, entities)

        [entity_summary] = get_summary_lines(entity_run)
        [override_summary] = get_summary_lines(override_run)
        assert (entity_summary["outcome"], entity_summary["targets"], entity_summary["skipped"]) == (
            "SUCCESS",
            "1",
            "1",
        )
        assert (override_summary["outcome"], override_summary["targets"], override_summary["skipped"]) == (
            "SUCCESS",
            "1",
            "0",
        )

    def test_setup_error_preserves_targets_and_skipped(self) -> None:
        """Verify setup error marks supported entities failed and keeps unsupported entities skipped."""
        entities = [make_entity("host-1", "HOSTNAME"), make_entity("user", "USERUNIQNAME")]
        with (
            patch.object(cancel_host_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(cancel_host_module, "extract_configuration_param"),
            patch.object(cancel_host_module, "extract_action_param", return_value=""),
            patch.object(cancel_host_module, "FireEyeHXManager", side_effect=FireEyeHXManagerError("x", 401)),
        ):
            mock_siemplify_action.return_value.target_entities = entities
            cancel_host_module.main()

        [summary] = get_summary_lines(mock_siemplify_action.return_value)
        assert (summary["targets"], summary["failed"], summary["skipped"]) == ("1", "1", "1")

    def test_entity_exception_fills_exc_type_and_http_status(self) -> None:
        """Populates exc_type and http_status from a caught entity failure."""
        error = FireEyeHXManagerError("server error", status_code=500)
        mock_siemplify = run_action(
            cancel_host_module,
            {"Agent Id": ""},
            lambda mock_manager: setattr(mock_manager.get_hosts, "side_effect", error),
            [make_entity("h", "HOSTNAME")],
        )

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "VENDOR_ERROR"
        assert summary["exc_type"] == "FireEyeHXManagerError"
        assert summary["http_status"] == "500"

    def test_entity_not_found_keeps_none(self) -> None:
        """Keeps exc_type and http_status NONE when host lookup returns an empty list."""
        mock_siemplify = run_action(
            cancel_host_module,
            {"Agent Id": ""},
            lambda mock_manager: setattr(mock_manager.get_hosts, "return_value", []),
            [make_entity("h", "HOSTNAME")],
        )

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "ENDPOINT_NOT_FOUND"
        assert summary["exc_type"] == "NONE"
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

        mock_siemplify = run_action(cancel_host_module, {"Agent Id": ""}, setup, entities)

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

        mock_siemplify = run_action(cancel_host_module, {"Agent Id": ""}, setup, entities)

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

        mock_siemplify = run_action(cancel_host_module, {"Agent Id": ""}, setup, entities)

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "VENDOR_ERROR"
        assert summary["exc_type"] == "FireEyeHXManagerError"
        assert summary["http_status"] == "500"


class TestCancelHostContainSetupGuard(unittest.TestCase):
    """Tests for pre-try parameter guards in Cancel Host Contain."""

    def _run_with_real_extractors(
        self,
        config: dict[str, object],
        params: dict[str, object],
        logger_side_effect: Exception | None = None,
    ) -> tuple[MagicMock, Exception]:
        with (
            patch.object(cancel_host_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(cancel_host_module, "FireEyeHXManager") as mock_manager_cls,
        ):
            mock_siemplify = mock_siemplify_action.return_value
            mock_siemplify.get_configuration.return_value = config
            mock_siemplify.parameters = params
            selected_entities = [make_entity("h", "HOSTNAME")]
            mock_siemplify.target_entities = selected_entities
            mock_siemplify.target_entity_ids = [(e.identifier, e.entity_type) for e in selected_entities]
            if logger_side_effect is not None:
                mock_siemplify.LOGGER.info.side_effect = logger_side_effect
            with pytest.raises(Exception) as raised:
                cancel_host_module.main()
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
                    assert summary["error_type"] == "CONFIGURATION_ERROR"
                    assert summary["execution_state"] == "FAILED"
                    assert summary["exc_type"] == "Exception"

    def test_optional_verify_ssl_and_agent_id_read_order(self) -> None:
        """Guards Verify SSL as CONFIGURATION_ERROR and Agent Id as INVALID_INPUT in order."""
        base = {"API Root": "https://hx.example.com", "Username": "u", "Password": "p"}
        mock_ssl, raised_ssl = self._run_with_real_extractors({**base, "Verify SSL": "invalid"}, {})
        assert "Verify SSL" in str(raised_ssl)
        assert get_summary_lines(mock_ssl)[0]["error_type"] == "CONFIGURATION_ERROR"

        with (
            patch.object(cancel_host_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(cancel_host_module, "extract_configuration_param", return_value="ok"),
            patch.object(
                cancel_host_module,
                "extract_action_param",
                side_effect=RuntimeError("agent id failed"),
            ),
        ):
            mock_siemplify_action.return_value.target_entities = [make_entity("h", "HOSTNAME")]
            with pytest.raises(RuntimeError, match="agent id failed"):
                cancel_host_module.main()
        assert get_summary_lines(mock_siemplify_action.return_value)[0]["error_type"] == "INVALID_INPUT"

    def test_failing_summary_logger_still_reraises_original(self) -> None:
        """Re-raises the original parameter error even when the summary logger fails."""

        def fail_summary(message: str) -> None:
            if message.startswith("ACTION_RESULT_SUMMARY"):
                raise RuntimeError("logger down")

        mock_siemplify, raised = self._run_with_real_extractors(
            {"Username": "u", "Password": "p"},
            {},
            logger_side_effect=fail_summary,
        )
        assert str(raised) == "Missing mandatory parameter API Root"
        mock_siemplify.LOGGER.warn.assert_called_once()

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
                    patch.object(cancel_host_module, "SiemplifyAction", return_value=guarded),
                ):
                    with pytest.raises(Exception, match="^Missing mandatory parameter API Root$"):
                        cancel_host_module.main()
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
