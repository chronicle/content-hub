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

import json
import unittest
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, PropertyMock, patch

import pytest
import requests
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED
from soar_sdk.SiemplifyUtils import unix_now

from ..actions import GetFile as get_file_module
from ..core import UtilsManager as utils_module
from ..core.FireEyeHXManager import (
    FireEyeHXManagerError,
    FireEyeHXNotFoundError,
)
from ..core.UtilsManager import TIMEOUT_MARKER_LOGGED_KEY
from .common import get_summary_lines, make_entity

if TYPE_CHECKING:
    from collections.abc import Callable


class TestGetFile(unittest.TestCase):
    @patch.object(get_file_module, "FireEyeHXManager")
    @patch.object(get_file_module, "extract_action_param")
    @patch.object(get_file_module, "extract_configuration_param")
    @patch.object(get_file_module, "SiemplifyAction")
    def test_start_file_acquisition_success(
        self,
        mock_siemplify_action,
        mock_extract_config,
        mock_extract_action,
        mock_manager_cls,
    ) -> None:
        mock_siemplify = mock_siemplify_action.return_value
        mock_manager = mock_manager_cls.return_value

        mock_manager.resolve_agent_id_from_entities.return_value = "agent-xyz-123"
        mock_manager.create_file_acquisition.return_value = {"_id": 99}

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "Agent Id":
                return "agent-xyz-123"
            if param_name == "File Path":
                return "C:\\windows\\system32\\notepad.exe"
            if param_name == "Use API Mode":
                return False
            if param_name == "External Id":
                return "ext-alert-1"
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        get_file_module.main(is_first_run=True)

        mock_manager.create_file_acquisition.assert_called_once_with(
            agent_id="agent-xyz-123",
            file_path="C:\\windows\\system32",
            file_name="notepad.exe",
            external_id="ext-alert-1",
            use_api_mode=False,
            comment="Acquiring file through Chronicle SOAR",
        )
        mock_siemplify.end.assert_called_once()
        args = mock_siemplify.end.call_args[0]
        assert "File acquisition 99 requested" in args[0]
        assert args[2] == 1  # EXECUTION_STATE_INPROGRESS

    @patch.object(get_file_module, "FireEyeHXManager")
    @patch.object(get_file_module, "extract_action_param")
    @patch.object(get_file_module, "extract_configuration_param")
    @patch.object(get_file_module, "SiemplifyAction")
    def test_start_file_acquisition_host_not_found(
        self,
        mock_siemplify_action,
        mock_extract_config,
        mock_extract_action,
        mock_manager_cls,
    ) -> None:
        mock_siemplify = mock_siemplify_action.return_value
        mock_manager = mock_manager_cls.return_value

        mock_manager.resolve_agent_id_from_entities.return_value = "invalid-agent"
        mock_manager.create_file_acquisition.side_effect = FireEyeHXNotFoundError(
            "HTTP Error 404: Host with the specified agent id (invalid-agent) was not found"
        )

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "Agent Id":
                return "invalid-agent"
            if param_name == "File Path":
                return "/tmp/malware.sh"
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        get_file_module.main(is_first_run=True)

        mock_siemplify.end.assert_called_once()
        args = mock_siemplify.end.call_args[0]
        assert "Host with the specified agent id (invalid-agent) was not found" in args[0]
        assert args[1] == "false"
        assert args[2] == 2  # EXECUTION_STATE_FAILED

    @patch.object(get_file_module, "FireEyeHXManager")
    @patch.object(get_file_module, "extract_action_param")
    @patch.object(get_file_module, "extract_configuration_param")
    @patch.object(get_file_module, "SiemplifyAction")
    def test_start_file_acquisition_not_supported_405(
        self,
        mock_siemplify_action,
        mock_extract_config,
        mock_extract_action,
        mock_manager_cls,
    ) -> None:
        mock_siemplify = mock_siemplify_action.return_value
        mock_manager = mock_manager_cls.return_value

        mock_manager.resolve_agent_id_from_entities.return_value = "linux-agent"
        mock_manager.create_file_acquisition.side_effect = FireEyeHXManagerError(
            "HTTP Error 405: File acquisitions are not supported by the target host"
        )

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "Agent Id":
                return "linux-agent"
            if param_name == "File Path":
                return "/tmp/malware.sh"
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        get_file_module.main(is_first_run=True)

        mock_siemplify.end.assert_called_once()
        args = mock_siemplify.end.call_args[0]
        assert "File acquisitions are not supported by the target host" in args[0]
        assert args[1] == "false"
        assert args[2] == 2

    @patch.object(get_file_module, "extract_zip_metadata")
    @patch.object(get_file_module, "FireEyeHXManager")
    @patch.object(get_file_module, "extract_action_param")
    @patch.object(get_file_module, "extract_configuration_param")
    @patch.object(get_file_module, "SiemplifyAction")
    def test_poll_file_acquisition_completed(
        self,
        mock_siemplify_action,
        mock_extract_config,
        mock_extract_action,
        mock_manager_cls,
        mock_extract_zip,
    ) -> None:
        mock_siemplify = mock_siemplify_action.return_value
        mock_manager = mock_manager_cls.return_value
        mock_extract_zip.return_value = {"md5": "abcd1234efgh"}

        mock_manager.get_file_acquisition_by_id.return_value = {
            "_id": 99,
            "state": "COMPLETE",
            "zip_file_size": 1024,
            "zip_passphrase": "secret-passphrase",
        }

        def extract_action_param_side_effect(siemplify, param_name, **kwargs):
            if param_name == "additional_data":
                return json.dumps({
                    "acquisition_id": 99,
                    "agent_id": "agent-xyz-123",
                    "file_name": "notepad.exe",
                    "file_path": "C:\\windows\\system32",
                })
            return kwargs.get("default_value")

        mock_extract_action.side_effect = extract_action_param_side_effect

        get_file_module.main(is_first_run=False)

        mock_manager.get_file_acquisition_by_id.assert_called_once_with(99)
        mock_manager.download_file_acquisition.assert_called_once()
        mock_siemplify.result.add_result_json.assert_called_once()
        json_res = mock_siemplify.result.add_result_json.call_args[0][0]
        assert json_res["state"] == "COMPLETE"
        assert json_res["md5"] == "abcd1234efgh"
        assert "download_path" in json_res
        assert json_res["download_path"].endswith(".zip")
        mock_siemplify.end.assert_called_once_with(
            "File 'notepad.exe' was successfully acquired from host agent-xyz-123.",
            "true",
            0,
        )


ACQUIRED_FILE_MANIFEST: dict[str, list[dict[str, object]]] = {
    "audits": [
        {
            "generator": "w32rawfile-acquisition",
            "results": [{"payload": "a1b2", "type": "application/octet-stream"}],
        }
    ]
}
POLL_CONTEXT: dict[str, int | str] = {
    "acquisition_id": 99,
    "agent_id": "agent-1",
    "file_name": "a.exe",
    "file_path": "C:\\temp",
}


def complete(mock_manager: MagicMock) -> None:
    """Make the acquisition complete.

    Args:
        mock_manager: The mocked manager.
    """
    mock_manager.get_file_acquisition_by_id.return_value = {"_id": 99, "state": "COMPLETE", "zip_file_size": 10}


class TestGetFileSummary(unittest.TestCase):
    """Tests for the failure reason and the summary line of Get File."""

    def run_action(
        self,
        is_first_run: bool,
        manager_setup: Callable[[MagicMock], None],
        **options: object,
    ) -> MagicMock:
        """Run the action with a mocked manager.

        Args:
            is_first_run: Whether the run is the first run.
            manager_setup: Configure the mocked manager.
            **options: agent_id, context (async state), entities, manifest, and deadline.

        Returns:
            The mocked action object.
        """
        agent_id = options.get("agent_id", "agent-1")
        params = {
            "Agent Id": agent_id,
            "File Path": "C:\\temp\\a.exe",
            "additional_data": json.dumps(options.get("context", POLL_CONTEXT)),
        }
        with (
            patch.object(get_file_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(get_file_module, "extract_configuration_param"),
            patch.object(get_file_module, "extract_action_param") as mock_extract_action,
            patch.object(get_file_module, "extract_zip_metadata", return_value=options.get("manifest", {})),
            patch.object(get_file_module, "FireEyeHXManager") as mock_manager_cls,
        ):
            mock_siemplify = mock_siemplify_action.return_value
            mock_siemplify.target_entities = options.get("entities", [])
            mock_siemplify.async_total_duration_deadline = options.get("deadline", 0)
            mock_siemplify.async_polling_interval_in_sec = 30
            mock_extract_action.side_effect = lambda siemplify, param_name, **kwargs: params.get(
                param_name,
                kwargs.get("default_value"),
            )
            mock_manager = mock_manager_cls.return_value
            mock_manager.resolve_agent_id_from_entities.return_value = agent_id
            mock_manager.lookup_errors = []
            manager_setup(mock_manager)
            get_file_module.main(is_first_run=is_first_run)

        return mock_siemplify

    def test_acquired_file(self) -> None:
        """Verifies file_acquired true and a SUCCESS summary line when the package has the file."""
        mock_siemplify = self.run_action(False, complete, manifest=ACQUIRED_FILE_MANIFEST)

        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert json_result["file_acquired"] is True
        assert "error_type" not in json_result
        mock_siemplify.end.assert_called_once_with(
            "File 'a.exe' was successfully acquired from host agent-1.",
            "true",
            0,
        )
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["outcome"] == "SUCCESS"
        assert summary["error_type"] == "NONE"
        assert summary["execution_state"] == "COMPLETED"

    def test_missing_file_keeps_success(self) -> None:
        """Verifies file_acquired false and FILE_NOT_FOUND while the action still completes with true."""
        manifest = {"audits": [{"generator": "w32rawfile-acquisition", "results": []}]}
        mock_siemplify = self.run_action(False, complete, manifest=manifest)

        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert json_result["file_acquired"] is False
        assert json_result["error_type"] == "FILE_NOT_FOUND"
        mock_siemplify.end.assert_called_once_with(
            "File 'a.exe' was successfully acquired from host agent-1.",
            "true",
            0,
        )
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["outcome"] == "FAILURE"
        assert summary["error_type"] == "FILE_NOT_FOUND"
        assert summary["execution_state"] == "COMPLETED"

    def test_has_acquired_file_shapes(self) -> None:
        """Verify has_acquired_file never raises and returns None for missing or malformed manifests."""
        cases = [
            (None, None),
            ([], None),
            ({}, None),
            ({"audits": None}, None),
            ({"audits": [None, {"generator": "file-acquisition", "results": None}]}, False),
            ({"audits": [None, {"generator": "w32rawfile-acquisition", "results": None}]}, False),
            (
                {
                    "audits": [
                        {
                            "generator": "w32rawfile-acquisition",
                            "results": [None, {"payload": "", "type": "application/octet-stream"}],
                        }
                    ]
                },
                False,
            ),
            (ACQUIRED_FILE_MANIFEST, True),
        ]
        for manifest, expected in cases:
            with self.subTest(manifest=manifest):
                assert get_file_module.has_acquired_file(manifest) is expected

    def test_empty_manifest_keeps_success(self) -> None:
        """Verify an empty manifest omits file_acquired and error_type, completes with true, and logs VENDOR_ERROR."""
        mock_siemplify = self.run_action(False, complete, manifest={})

        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert "file_acquired" not in json_result
        assert "error_type" not in json_result
        mock_siemplify.end.assert_called_once_with(
            "File 'a.exe' was successfully acquired from host agent-1.",
            "true",
            EXECUTION_STATE_COMPLETED,
        )
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["outcome"] == "FAILURE"
        assert summary["error_type"] == "VENDOR_ERROR"
        assert summary["execution_state"] == "COMPLETED"

    def test_malformed_manifest_keeps_success(self) -> None:
        """Verify a malformed manifest does not crash, completes with true, and logs VENDOR_ERROR."""
        mock_siemplify = self.run_action(False, complete, manifest={"audits": None})

        json_result = mock_siemplify.result.add_result_json.call_args[0][0]
        assert "file_acquired" not in json_result
        assert "error_type" not in json_result
        mock_siemplify.end.assert_called_once_with(
            "File 'a.exe' was successfully acquired from host agent-1.",
            "true",
            EXECUTION_STATE_COMPLETED,
        )
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["outcome"] == "FAILURE"
        assert summary["error_type"] == "VENDOR_ERROR"
        assert summary["execution_state"] == "COMPLETED"

    def test_create_errors(self) -> None:
        """Verifies the error type of each create acquisition failure."""
        cases = [
            (FireEyeHXNotFoundError("host", status_code=404, error_type="ENDPOINT_NOT_FOUND"), "ENDPOINT_NOT_FOUND"),
            (FireEyeHXNotFoundError("dev", status_code=404, error_type="ENDPOINT_UNAVAILABLE"), "ENDPOINT_UNAVAILABLE"),
            (FireEyeHXManagerError("405", status_code=405, error_type="UNSUPPORTED_ENDPOINT"), "UNSUPPORTED_ENDPOINT"),
            (ValueError("boom"), "UNKNOWN_ERROR"),
        ]
        for error, expected in cases:
            with self.subTest(expected=expected):

                def setup(mock_manager: MagicMock, error: Exception = error) -> None:
                    mock_manager.create_file_acquisition.side_effect = error

                mock_siemplify = self.run_action(True, setup)

                assert mock_siemplify.end.call_args[0][1:] == ("false", 2)
                [summary] = get_summary_lines(mock_siemplify)
                assert summary["error_type"] == expected
                assert summary["execution_state"] == "FAILED"
                assert summary["targets"] == "1"

    def test_no_acquisition_id(self) -> None:
        """Verifies VENDOR_ERROR when the create response has no acquisition ID."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.create_file_acquisition.return_value = {}

        mock_siemplify = self.run_action(True, setup)

        assert get_summary_lines(mock_siemplify)[0]["error_type"] == "VENDOR_ERROR"

    def test_no_agent_without_entities(self) -> None:
        """Verifies a zero-target INVALID_INPUT line when there is no Agent Id and no entity."""
        mock_siemplify = self.run_action(True, lambda mock_manager: None, agent_id=None)

        mock_siemplify.end.assert_called_once_with(
            "No valid agent_id was supplied or found across target entities.",
            "false",
            2,
        )
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "INVALID_INPUT"
        assert summary["targets"] == "0"

    def test_no_agent_after_failed_lookup(self) -> None:
        """Verifies that a failed host lookup request is reported instead of ENDPOINT_NOT_FOUND."""
        entity = MagicMock(identifier="host-1", entity_type="HOSTNAME")

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.lookup_errors = [requests.ConnectionError("refused")]

        mock_siemplify = self.run_action(True, setup, agent_id=None, entities=[entity])

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "CONNECTION_ERROR"
        assert summary["targets"] == "1"

    def test_poll_errors(self) -> None:
        """Verifies the error type of each polling failure."""
        cases = [
            ({"_id": 99, "state": "COMPLETE", "zip_file_size": 200 * 1024 * 1024}, None, "FILE_RESTRICTED"),
            ({"_id": 99, "state": "FAILED"}, None, "VENDOR_ERROR"),
            ({"_id": 99, "state": "EXPIRED"}, None, "TIMEOUT"),
            ({"_id": 99, "state": "DELETED"}, None, "CANCELLED"),
            ({"_id": 99, "state": "CANCELLED"}, None, "CANCELLED"),
            ({"_id": 99, "state": "COMPLETE"}, FireEyeHXManagerError("x", status_code=500), "VENDOR_ERROR"),
        ]
        for data, download_error, expected in cases:
            with self.subTest(expected=expected, state=data["state"]):

                def setup(
                    mock_manager: MagicMock,
                    data: dict[str, int | str] = data,
                    download_error: Exception | None = download_error,
                ) -> None:
                    mock_manager.get_file_acquisition_by_id.return_value = data
                    mock_manager.download_file_acquisition.side_effect = download_error

                mock_siemplify = self.run_action(False, setup)

                assert mock_siemplify.end.call_args[0][1:] == ("false", 2)
                assert get_summary_lines(mock_siemplify)[0]["error_type"] == expected

    def test_status_fetch_error(self) -> None:
        """Verifies the error type when the acquisition status cannot be fetched."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.get_file_acquisition_by_id.side_effect = FireEyeHXManagerError("x", status_code=401)

        mock_siemplify = self.run_action(False, setup)

        assert get_summary_lines(mock_siemplify)[0]["error_type"] == "AUTHENTICATION_FAILED"

    def test_in_progress_poll_has_no_line(self) -> None:
        """Verifies that an in-progress poll far from the deadline logs no line and adds only skipped_count."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.get_file_acquisition_by_id.return_value = {"_id": 99, "state": "RUNNING"}

        mock_siemplify = self.run_action(False, setup, deadline=unix_now() + 3_600_000)

        assert mock_siemplify.end.call_args[0][2] == 1
        assert get_summary_lines(mock_siemplify) == []
        assert json.loads(mock_siemplify.end.call_args[0][1]) == {**POLL_CONTEXT, "skipped_count": 0}

    def test_state_without_skipped_count_gets_it_on_first_poll(self) -> None:
        """Verify a state saved without skipped_count loads, and the first poll saves the count for later polls."""
        entities = [make_entity("host-1", "HOSTNAME"), make_entity("user", "USERUNIQNAME")]

        def running_setup(mock_manager: MagicMock) -> None:
            mock_manager.get_file_acquisition_by_id.return_value = {"_id": 99, "state": "RUNNING"}

        poll = self.run_action(False, running_setup, agent_id=None, entities=entities, deadline=unix_now() + 3_600_000)
        poll_state = json.loads(poll.end.call_args[0][1])
        final = self.run_action(False, complete, agent_id=None, context=poll_state, manifest=ACQUIRED_FILE_MANIFEST)

        assert poll_state == {**POLL_CONTEXT, "skipped_count": 1}
        [summary] = get_summary_lines(final)
        assert (summary["outcome"], summary["targets"], summary["skipped"]) == ("SUCCESS", "1", "1")

    def test_timeout_marker_once(self) -> None:
        """Verifies one IN_PROGRESS TIMEOUT marker near the deadline, with the flag saved in the state."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.get_file_acquisition_by_id.return_value = {"_id": 99, "state": "ERROR"}

        first = self.run_action(False, setup, deadline=unix_now() + 10_000)
        state = json.loads(first.end.call_args[0][1])
        second = self.run_action(False, setup, deadline=unix_now() + 10_000, context=state)

        assert first.end.call_args[0][2] == 1
        assert second.end.call_args[0][2] == 1
        [marker] = get_summary_lines(first)
        assert marker["error_type"] == "TIMEOUT"
        assert marker["execution_state"] == "IN_PROGRESS"
        assert state[TIMEOUT_MARKER_LOGGED_KEY] is True
        assert get_summary_lines(second) == []

    def test_setup_error_skips_logout(self) -> None:
        """Verifies that a failed login logs the run error and does not call logout on a missing manager."""
        with (
            patch.object(get_file_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(get_file_module, "extract_configuration_param"),
            patch.object(get_file_module, "extract_action_param"),
            patch.object(get_file_module, "FireEyeHXManager", side_effect=FireEyeHXManagerError("x", status_code=401)),
        ):
            get_file_module.main(is_first_run=True)

        mock_siemplify = mock_siemplify_action.return_value
        mock_siemplify.end.assert_called_once_with("Failed to execute action! Error is x", "false", 2)
        mock_siemplify.LOGGER.exception.assert_called_once_with("Failed to execute action! Error is x")
        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "AUTHENTICATION_FAILED"
        assert summary["exc_type"] == "FireEyeHXManagerError"
        assert summary["http_status"] == "401"

    def test_summary_failure_keeps_result(self) -> None:
        """Verifies that a failing summary logger does not change the result of the action."""

        def setup(mock_manager: MagicMock) -> None:
            mock_manager.create_file_acquisition.return_value = {}

        with patch.object(utils_module, "build_action_result_summary", side_effect=RuntimeError("boom")):
            mock_siemplify = self.run_action(True, setup)

        mock_siemplify.end.assert_called_once_with(
            "Failed to acquire file: No acquisition ID in response data: {}",
            "false",
            2,
        )

    def test_only_unsupported_entity_reports_skipped(self) -> None:
        """Verify unsupported entities report skipped=1 when no Agent Id is provided."""
        mock_siemplify = self.run_action(
            True,
            lambda mock_manager: None,
            agent_id=None,
            entities=[make_entity("user", "USERUNIQNAME")],
        )

        [summary] = get_summary_lines(mock_siemplify)
        assert summary["error_type"] == "INVALID_INPUT"
        assert (summary["targets"], summary["failed"], summary["skipped"]) == ("0", "0", "1")

    def test_skipped_persisted_across_async_polls(self) -> None:
        """Verify skipped_count is persisted on first run and preserved across polling runs."""
        entities = [make_entity("host-1", "HOSTNAME"), make_entity("user", "USERUNIQNAME")]

        def first_setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = "agent-1"
            mock_manager.create_file_acquisition.return_value = {"_id": 99}

        def running_setup(mock_manager: MagicMock) -> None:
            mock_manager.get_file_acquisition_by_id.return_value = {"_id": 99, "state": "RUNNING"}

        first = self.run_action(True, first_setup, agent_id=None, entities=entities)
        first_state = json.loads(first.end.call_args[0][1])
        assert first_state["skipped_count"] == 1

        poll = self.run_action(False, running_setup, agent_id=None, context=first_state, deadline=unix_now() + 10_000)
        poll_state = json.loads(poll.end.call_args[0][1])
        [marker] = get_summary_lines(poll)
        assert marker["skipped"] == "1"

        final = self.run_action(False, complete, agent_id=None, context=poll_state, manifest=ACQUIRED_FILE_MANIFEST)
        [summary] = get_summary_lines(final)
        assert (summary["outcome"], summary["targets"], summary["failed"], summary["skipped"]) == (
            "SUCCESS",
            "1",
            "0",
            "1",
        )

    def test_agent_id_overrides_unsupported_entities_across_polls(self) -> None:
        """Verify Agent Id override persists skipped_count=0 even when entities exist on polls."""
        entities = [make_entity("user", "USERUNIQNAME")]

        def first_setup(mock_manager: MagicMock) -> None:
            mock_manager.create_file_acquisition.return_value = {"_id": 99}

        first = self.run_action(True, first_setup, agent_id="agent-1", entities=entities)
        first_state = json.loads(first.end.call_args[0][1])
        assert first_state["skipped_count"] == 0

        final = self.run_action(
            False,
            complete,
            agent_id=None,
            entities=entities,
            context=first_state,
            manifest=ACQUIRED_FILE_MANIFEST,
        )
        [summary] = get_summary_lines(final)
        assert (summary["outcome"], summary["targets"], summary["failed"], summary["skipped"]) == (
            "SUCCESS",
            "1",
            "0",
            "0",
        )

    def test_create_errors_fill_exc_type_and_status(self) -> None:
        """Fills exc_type and http_status for manager and unexpected create acquisition errors."""
        cases = [
            (
                FireEyeHXNotFoundError("host", status_code=404, error_type="ENDPOINT_NOT_FOUND"),
                "ENDPOINT_NOT_FOUND",
                "FireEyeHXNotFoundError",
                "404",
            ),
            (ValueError("boom"), "UNKNOWN_ERROR", "ValueError", "NONE"),
        ]
        for error, expected_type, expected_exc, expected_status in cases:
            with self.subTest(expected_type=expected_type):
                mock_siemplify = self.run_action(
                    True,
                    lambda mock_manager, err=error: setattr(mock_manager.create_file_acquisition, "side_effect", err),
                )
                [summary] = get_summary_lines(mock_siemplify)
                assert (summary["error_type"], summary["exc_type"], summary["http_status"]) == (
                    expected_type,
                    expected_exc,
                    expected_status,
                )

    def test_poll_status_and_download_errors_fill_exc_type_and_status(self) -> None:
        """Fills exc_type and http_status for status fetch and download exceptions."""
        status_err = FireEyeHXManagerError("unauth", status_code=401)
        status_run = self.run_action(
            False,
            lambda mock_manager: setattr(mock_manager.get_file_acquisition_by_id, "side_effect", status_err),
        )
        [status_summary] = get_summary_lines(status_run)
        assert (status_summary["error_type"], status_summary["exc_type"], status_summary["http_status"]) == (
            "AUTHENTICATION_FAILED",
            "FireEyeHXManagerError",
            "401",
        )

        dl_err = FireEyeHXManagerError("bad gateway", status_code=502)

        def dl_setup(mock_manager: MagicMock) -> None:
            mock_manager.get_file_acquisition_by_id.return_value = {"_id": 99, "state": "COMPLETE", "zip_file_size": 10}
            mock_manager.download_file_acquisition.side_effect = dl_err

        dl_run = self.run_action(False, dl_setup)
        [dl_summary] = get_summary_lines(dl_run)
        assert (dl_summary["error_type"], dl_summary["exc_type"], dl_summary["http_status"]) == (
            "VENDOR_ERROR",
            "FireEyeHXManagerError",
            "502",
        )

    def test_lookup_errors_count_only_when_no_agent_selected(self) -> None:
        """Records lookup errors when no agent is resolved and ignores them when an agent is selected."""
        entity = make_entity("host-1", "HOSTNAME")
        lookup_err = FireEyeHXManagerError("rate limited", status_code=429)

        def no_agent_setup(mock_manager: MagicMock) -> None:
            mock_manager.lookup_errors = [lookup_err]

        missed = self.run_action(True, no_agent_setup, agent_id=None, entities=[entity])
        [missed_summary] = get_summary_lines(missed)
        assert (missed_summary["error_type"], missed_summary["exc_type"], missed_summary["http_status"]) == (
            "RATE_LIMITED",
            "FireEyeHXManagerError",
            "429",
        )

        def selected_setup(mock_manager: MagicMock) -> None:
            mock_manager.resolve_agent_id_from_entities.return_value = "agent-2"
            mock_manager.lookup_errors = [lookup_err]
            mock_manager.create_file_acquisition.return_value = {}

        selected = self.run_action(True, selected_setup, agent_id=None, entities=[entity])
        [selected_summary] = get_summary_lines(selected)
        assert (selected_summary["error_type"], selected_summary["exc_type"], selected_summary["http_status"]) == (
            "VENDOR_ERROR",
            "NONE",
            "NONE",
        )

    def test_oversized_delete_error_and_fixed_types_stay_none(self) -> None:
        """Does not record the ignored delete error on oversized packages or fixed-type failures."""

        def oversized_setup(mock_manager: MagicMock) -> None:
            mock_manager.get_file_acquisition_by_id.return_value = {
                "_id": 99,
                "state": "COMPLETE",
                "zip_file_size": 200 * 1024 * 1024,
            }
            mock_manager.delete_file_acquisition.side_effect = FireEyeHXManagerError("delete failed", status_code=500)

        oversized = self.run_action(False, oversized_setup)
        [summary] = get_summary_lines(oversized)
        assert (summary["error_type"], summary["exc_type"], summary["http_status"]) == (
            "FILE_RESTRICTED",
            "NONE",
            "NONE",
        )

        manifest = {"audits": [{"generator": "w32rawfile-acquisition", "results": []}]}
        missing_file = self.run_action(False, complete, manifest=manifest)
        [missing_summary] = get_summary_lines(missing_file)
        assert (missing_summary["error_type"], missing_summary["exc_type"], missing_summary["http_status"]) == (
            "FILE_NOT_FOUND",
            "NONE",
            "NONE",
        )

    def test_timeout_marker_keeps_state_keys_and_none_fields(self) -> None:
        """Keeps async state keys unchanged and leaves exc_type and http_status NONE on the timeout marker."""

        def running_setup(mock_manager: MagicMock) -> None:
            mock_manager.get_file_acquisition_by_id.return_value = {"_id": 99, "state": "RUNNING"}

        first = self.run_action(False, running_setup, deadline=unix_now() + 10_000)
        state = json.loads(first.end.call_args[0][1])
        [marker] = get_summary_lines(first)
        assert set(state.keys()) == {*POLL_CONTEXT.keys(), "skipped_count", TIMEOUT_MARKER_LOGGED_KEY}
        assert (marker["error_type"], marker["exc_type"], marker["http_status"]) == ("TIMEOUT", "NONE", "NONE")


class TestGetFileSetupGuard(unittest.TestCase):
    """Tests for pre-try parameter guards in Get File."""

    def _run_with_real_extractors(
        self,
        config: dict[str, object],
        params: dict[str, object],
        is_first_run: bool = True,
        entities: list[MagicMock] | None = None,
        logger_side_effect: Exception | None = None,
    ) -> tuple[MagicMock, Exception]:
        with (
            patch.object(get_file_module, "SiemplifyAction") as mock_siemplify_action,
            patch.object(get_file_module, "FireEyeHXManager") as mock_manager_cls,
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
                get_file_module.main(is_first_run=is_first_run)
            mock_manager_cls.assert_not_called()
            mock_siemplify.end.assert_not_called()
        return mock_siemplify, raised.value

    def test_mandatory_settings_missing_and_empty(self) -> None:
        """Logs CONFIGURATION_ERROR and re-raises for missing or empty mandatory settings."""
        base = {"API Root": "https://hx.example.com", "Username": "u", "Password": "p"}
        for name in ("API Root", "Username", "Password"):
            for value_mode in ("missing", "empty"):
                config = dict(base)
                if value_mode == "missing":
                    config.pop(name)
                else:
                    config[name] = ""
                with self.subTest(param=name, mode=value_mode):
                    mock_siemplify, raised = self._run_with_real_extractors(
                        config,
                        {"File Path": "C:\\temp\\a.exe"},
                    )
                    assert str(raised) == f"Missing mandatory parameter {name}"
                    [summary] = get_summary_lines(mock_siemplify)
                    assert summary["error_type"] == "CONFIGURATION_ERROR"
                    assert summary["execution_state"] == "FAILED"

    def test_file_path_mandatory_on_first_run_only(self) -> None:
        """Guards missing or empty File Path as INVALID_INPUT on first run and allows empty on polls."""
        base = {"API Root": "https://hx.example.com", "Username": "u", "Password": "p"}
        for params in ({}, {"File Path": ""}):
            with self.subTest(params=params):
                mock_siemplify, raised = self._run_with_real_extractors(base, params, is_first_run=True)
                assert str(raised) == "Missing mandatory parameter File Path"
                [summary] = get_summary_lines(mock_siemplify)
                assert summary["error_type"] == "INVALID_INPUT"
                assert (summary["targets"], summary["failed"], summary["skipped"]) == ("1", "1", "0")

        mock_poll, raised_poll = self._run_with_real_extractors(
            base,
            {"Use API Mode": "maybe"},
            is_first_run=False,
            entities=[],
        )
        assert "Use API Mode" in str(raised_poll)
        [poll_summary] = get_summary_lines(mock_poll)
        assert poll_summary["error_type"] == "INVALID_INPUT"
        assert (poll_summary["targets"], poll_summary["failed"]) == ("1", "1")

    def test_read_order_and_agent_id_skips_target_entities(self) -> None:
        """Preserves read order with two bad inputs and avoids reading target_entities when Agent Id is set."""
        base = {"API Root": "https://hx.example.com", "Username": "u", "Password": "p"}
        mock_order, raised_order = self._run_with_real_extractors(
            {**base, "Verify SSL": "bad"},
            {"File Path": ""},
        )
        assert "Verify SSL" in str(raised_order)
        assert get_summary_lines(mock_order)[0]["error_type"] == "CONFIGURATION_ERROR"

        class GuardedAction:
            LOGGER = MagicMock()
            get_configuration = MagicMock(return_value=base)
            parameters = {"Agent Id": "agent-1", "File Path": ""}

            @property
            def target_entities(self) -> list[MagicMock]:
                raise AssertionError("target_entities should not be read when Agent Id is set")

        guarded = GuardedAction()
        with patch.object(get_file_module, "SiemplifyAction", return_value=guarded):
            with pytest.raises(Exception, match="Missing mandatory parameter File Path"):
                get_file_module.main(is_first_run=True)
        [summary] = get_summary_lines(guarded)
        assert (summary["error_type"], summary["targets"], summary["failed"], summary["skipped"]) == (
            "INVALID_INPUT",
            "1",
            "1",
            "0",
        )

    def test_failing_summary_logger_still_reraises_original(self) -> None:
        """Re-raises the original error even when the summary logger fails."""

        def fail_summary(message: str) -> None:
            if message.startswith("ACTION_RESULT_SUMMARY"):
                raise RuntimeError("logger broken")

        mock_siemplify, raised = self._run_with_real_extractors(
            {"Username": "u", "Password": "p"},
            {"File Path": "C:\\temp\\a.exe"},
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
                        self.parameters: dict[str, object] = {"File Path": "C:\\temp\\a.exe"}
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
                    patch.object(get_file_module, "SiemplifyAction", return_value=guarded),
                ):
                    with pytest.raises(Exception, match="^Missing mandatory parameter API Root$"):
                        get_file_module.main(is_first_run=True)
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
