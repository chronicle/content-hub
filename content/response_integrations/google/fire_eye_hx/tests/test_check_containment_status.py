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

from ..actions import CheckContainmentStatus as check_status_module
from ..core.FireEyeHXManager import FireEyeHXManagerError, FireEyeHXNotFoundError
from .common import get_summary_lines, make_entity, run_action


class TestCheckContainmentStatus(unittest.TestCase):
    @patch.object(check_status_module, "FireEyeHXManager")
    @patch.object(check_status_module, "extract_action_param")
    @patch.object(check_status_module, "extract_configuration_param")
    @patch.object(check_status_module, "SiemplifyAction")
    def test_check_containment_status_normal(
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
        mock_host.containment_state = "normal"
        mock_manager.get_host_by_agent_id.return_value = mock_host
        mock_manager.resolve_agent_id_from_entities.return_value = "test-agent-123"
        mock_manager.get_containment_status.return_value = {"state": "normal"}

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "Agent Id":
                return "test-agent-123"
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        check_status_module.main()

        mock_siemplify.result.add_result_json.assert_called_once()
        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert "test-agent-123" in json_result["operation_results"]
        assert json_result["operation_results"]["test-agent-123"]["result"] == "success"
        assert json_result["operation_results"]["test-agent-123"]["status"] == "uncontained"
        assert json_result["device_metadata"] == {"_id": "test-agent-123", "hostname": "TEST-HOST"}
        mock_siemplify.end.assert_called_once_with(
            "Host with Agent ID test-agent-123 containment status: uncontained",
            "uncontained",
            0,
        )

    @patch.object(check_status_module, "FireEyeHXManager")
    @patch.object(check_status_module, "extract_action_param")
    @patch.object(check_status_module, "extract_configuration_param")
    @patch.object(check_status_module, "SiemplifyAction")
    def test_check_containment_status_contained(
        self,
        mock_siemplify_action,
        mock_extract_config,
        mock_extract_action,
        mock_manager_cls,
    ) -> None:
        mock_siemplify = mock_siemplify_action.return_value
        mock_manager = mock_manager_cls.return_value

        mock_host = MagicMock()
        mock_host.raw_data = {"_id": "test-agent-456", "hostname": "TEST-HOST-2"}
        mock_host.containment_state = "contained"
        mock_manager.get_host_by_agent_id.return_value = mock_host
        mock_manager.resolve_agent_id_from_entities.return_value = "test-agent-456"
        mock_manager.get_containment_status.return_value = {"state": "contained"}

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "Agent Id":
                return "test-agent-456"
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        check_status_module.main()

        mock_siemplify.result.add_result_json.assert_called_once()
        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert json_result["operation_results"]["test-agent-456"]["status"] == "contained"
        mock_siemplify.end.assert_called_once_with(
            "Host with Agent ID test-agent-456 containment status: contained",
            "contained",
            0,
        )

    @patch.object(check_status_module, "FireEyeHXManager")
    @patch.object(check_status_module, "extract_action_param")
    @patch.object(check_status_module, "extract_configuration_param")
    @patch.object(check_status_module, "SiemplifyAction")
    def test_check_containment_status_address_entity(
        self,
        mock_siemplify_action,
        mock_extract_config,
        mock_extract_action,
        mock_manager_cls,
    ) -> None:
        mock_siemplify = mock_siemplify_action.return_value
        mock_manager = mock_manager_cls.return_value

        mock_entity = MagicMock()
        mock_entity.identifier = "10.0.0.50"
        mock_entity.entity_type = "ADDRESS"
        mock_siemplify.target_entities = [mock_entity]

        mock_host = MagicMock()
        mock_host.raw_data = {"_id": "resolved-ip-agent-999", "primary_ip_address": "10.0.0.50"}
        mock_host.containment_state = "contained"
        mock_manager.get_host_by_agent_id.return_value = mock_host
        mock_manager.resolve_agent_id_from_entities.return_value = "resolved-ip-agent-999"
        mock_manager.get_containment_status.return_value = {"state": "contained"}

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "Agent Id":
                return ""
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        check_status_module.main()

        mock_manager.resolve_agent_id_from_entities.assert_called_once_with(
            target_entities=[mock_entity],
            agent_id_param="",
        )
        mock_siemplify.end.assert_called_once_with(
            "Host with Agent ID resolved-ip-agent-999 containment status: contained",
            "contained",
            0,
        )


class TestCheckContainmentStatusSummary(unittest.TestCase):
    """Tests for the failure reason and the summary line of Check Containment Status."""

    def test_status_error(self) -> None:
        """Verifies the error type in the failure entry and the summary line."""
        error = FireEyeHXNotFoundError("Unable to get containment status for host a: x", 404, "ENDPOINT_NOT_FOUND")

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = "a"
            mock_manager.get_host_by_agent_id.side_effect = error
            mock_manager.get_containment_status.side_effect = error

        mock_siemplify = run_action(check_status_module, {"Agent Id": "a"}, setup)

        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert json_result["operation_results"]["a"]["error_type"] == "ENDPOINT_NOT_FOUND"
        mock_siemplify.end.assert_called_once_with(
            f"Failed to get containment status for Agent ID: a. Error: {error}",
            "false",
            2,
        )
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "ENDPOINT_NOT_FOUND"
        assert summary["targets"] == "1"
        assert summary["exc_type"] == "FireEyeHXNotFoundError"
        assert summary["http_status"] == "404"

    def test_success_line(self) -> None:
        """Verifies a SUCCESS summary line for a status lookup."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = "a"
            mock_manager.get_host_by_agent_id.return_value = MagicMock(containment_state="contained", raw_data={})

        mock_siemplify = run_action(check_status_module, {"Agent Id": "a"}, setup)

        assert mock_siemplify.end.call_args[0][1:] == ("contained", 0)
        [summary] = get_summary_lines(mock_siemplify)
        assert (summary["outcome"], summary["error_type"], summary["targets"]) == ("SUCCESS", "NONE", "1")

    def test_agent_not_found(self) -> None:
        """Verifies ENDPOINT_NOT_FOUND when no agent matches the entities."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = None

        mock_siemplify = run_action(check_status_module, {}, setup, [make_entity("10.0.0.1", "ADDRESS")])

        mock_siemplify.end.assert_called_once_with(
            "No Agent ID was provided or could be resolved from entities.",
            "false",
            2,
        )
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "ENDPOINT_NOT_FOUND"
        assert summary["targets"] == "1"

    def test_no_input(self) -> None:
        """Verifies a zero-target INVALID_INPUT line when there is no Agent Id and no entity."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = None

        mock_siemplify = run_action(check_status_module, {}, setup)

        [summary] = get_summary_lines(mock_siemplify)
        assert (summary["error_type"], summary["targets"]) == ("INVALID_INPUT", "0")

    def test_setup_error_skips_logout(self) -> None:
        """Verifies that a failed login does not call logout on a missing manager."""
        with (
            patch.object(check_status_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(check_status_module, "extract_configuration_param"),
            patch.object(check_status_module, "extract_action_param"),
            patch.object(check_status_module, "FireEyeHXManager", side_effect=FireEyeHXManagerError("x", 403)),
        ):
            check_status_module.main()

        mock_siemplify = mock_siemplify_action.return_value
        mock_siemplify.LOGGER.exception.assert_called_once_with("Failed to execute action! Error is x")
        assert get_summary_lines(mock_siemplify)[0]["error_type"] == "PERMISSION_DENIED"

    def test_only_unsupported_entity_reports_skipped(self) -> None:
        """Verify unsupported entities report skipped=1 when no Agent Id is provided."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = None

        mock_siemplify = run_action(check_status_module, {}, setup, [make_entity("user", "USERUNIQNAME")])

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "INVALID_INPUT"
        assert (summary["targets"], summary["failed"], summary["skipped"]) == ("0", "0", "1")

    def test_unsupported_entity_skipped_vs_agent_id_override(self) -> None:
        """Verify unsupported entities increment skipped unless Agent Id overrides target entities."""
        entities = [make_entity("10.0.0.1", "ADDRESS"), make_entity("user", "USERUNIQNAME")]

        def resolved_setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = "a"
            mock_manager.get_host_by_agent_id.return_value = MagicMock(containment_state="contained", raw_data={})

        def missing_setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = None

        entity_ok = run_action(check_status_module, {"Agent Id": ""}, resolved_setup, entities)
        entity_missing = run_action(check_status_module, {"Agent Id": ""}, missing_setup, entities)
        override_ok = run_action(check_status_module, {"Agent Id": "a"}, resolved_setup, entities)

        [ok_summary] = get_summary_lines(entity_ok)
        [missing_summary] = get_summary_lines(entity_missing)
        [override_summary] = get_summary_lines(override_ok)
        assert (ok_summary["outcome"], ok_summary["targets"], ok_summary["failed"], ok_summary["skipped"]) == (
            "SUCCESS",
            "1",
            "0",
            "1",
        )
        assert (
            missing_summary["error_type"],
            missing_summary["targets"],
            missing_summary["failed"],
            missing_summary["skipped"],
        ) == ("ENDPOINT_NOT_FOUND", "1", "1", "1")
        assert (override_summary["outcome"], override_summary["targets"], override_summary["skipped"]) == (
            "SUCCESS",
            "1",
            "0",
        )

    def test_agent_not_found_with_lookup_errors_fills_exc_type_and_status(self) -> None:
        """Reports exc_type and http_status from lookup errors when no agent is resolved."""
        lookup_error = FireEyeHXManagerError("rate limited", status_code=429)

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = None
            mock_manager.lookup_errors = [lookup_error]

        mock_siemplify = run_action(check_status_module, {}, setup, [make_entity("10.0.0.1", "ADDRESS")])

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "RATE_LIMITED"
        assert summary["exc_type"] == "FireEyeHXManagerError"
        assert summary["http_status"] == "429"

    def test_lookup_errors_ignored_when_agent_resolved(self) -> None:
        """Does not record lookup errors when resolve_agent_id_from_entities succeeds."""
        lookup_error = requests.ConnectionError("first lookup failed")

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = "a"
            mock_manager.lookup_errors = [lookup_error]
            mock_manager.get_host_by_agent_id.return_value = MagicMock(containment_state="contained", raw_data={})

        mock_siemplify = run_action(check_status_module, {}, setup, [make_entity("h", "HOSTNAME")])

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["outcome"] == "SUCCESS"
        assert summary["exc_type"] == "NONE"
        assert summary["http_status"] == "NONE"

    def test_agent_not_found_without_lookup_errors_stays_none(self) -> None:
        """Keeps exc_type and http_status NONE when agent lookup returns no errors."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = None
            mock_manager.lookup_errors = []

        mock_siemplify = run_action(check_status_module, {}, setup, [make_entity("10.0.0.1", "ADDRESS")])

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "ENDPOINT_NOT_FOUND"
        assert summary["exc_type"] == "NONE"
        assert summary["http_status"] == "NONE"


class TestCheckContainmentStatusSetupGuard(unittest.TestCase):
    """Tests for pre-try parameter guards in Check Containment Status."""

    def _run_with_real_extractors(
        self,
        config: dict[str, object],
        params: dict[str, object],
        entities: list[MagicMock] | None = None,
        logger_side_effect: Exception | None = None,
    ) -> tuple[MagicMock, Exception]:
        with (
            patch.object(check_status_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(check_status_module, "FireEyeHXManager") as mock_manager_cls,
        ):
            mock_siemplify = mock_siemplify_action.return_value
            mock_siemplify.get_configuration.return_value = config
            mock_siemplify.parameters = params
            selected_entities = (
                entities
                if entities is not None
                else [make_entity("h1", "HOSTNAME"), make_entity("h2", "HOSTNAME")]
            )
            mock_siemplify.target_entities = selected_entities
            mock_siemplify.target_entity_ids = [(e.identifier, e.entity_type) for e in selected_entities]
            if logger_side_effect is not None:
                mock_siemplify.LOGGER.info.side_effect = logger_side_effect
            with pytest.raises(Exception) as raised:
                check_status_module.main()
            mock_manager_cls.assert_not_called()
            mock_siemplify.end.assert_not_called()
        return mock_siemplify, raised.value

    def test_mandatory_settings_missing_and_empty_use_single_target(self) -> None:
        """Reports CONFIGURATION_ERROR with targets=1 for single-target action even with multiple entities."""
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
                    assert (summary["targets"], summary["failed"], summary["skipped"]) == ("1", "1", "0")

    def test_optional_verify_ssl_and_agent_id_errors(self) -> None:
        """Guards Verify SSL as CONFIGURATION_ERROR and Agent Id as INVALID_INPUT."""
        base = {"API Root": "https://hx.example.com", "Username": "u", "Password": "p"}
        mock_ssl, raised_ssl = self._run_with_real_extractors({**base, "Verify SSL": "nope"}, {})
        assert "Verify SSL" in str(raised_ssl)
        assert get_summary_lines(mock_ssl)[0]["error_type"] == "CONFIGURATION_ERROR"

        with (
            patch.object(check_status_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(check_status_module, "extract_configuration_param", return_value="ok"),
            patch.object(
                check_status_module,
                "extract_action_param",
                side_effect=RuntimeError("agent id failed"),
            ),
        ):
            mock_siemplify_action.return_value.target_entities = [make_entity("h", "HOSTNAME")]
            with pytest.raises(RuntimeError, match="agent id failed"):
                check_status_module.main()
        assert get_summary_lines(mock_siemplify_action.return_value)[0]["error_type"] == "INVALID_INPUT"

    def test_failing_summary_logger_still_reraises_original(self) -> None:
        """Re-raises the original error even when the summary logger raises."""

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
            ("legacy_strings", ["legacy-a", "legacy-b"], "1", "0"),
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
                    patch.object(check_status_module, "SiemplifyAction", return_value=guarded),
                ):
                    with pytest.raises(Exception, match="^Missing mandatory parameter API Root$"):
                        check_status_module.main()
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
