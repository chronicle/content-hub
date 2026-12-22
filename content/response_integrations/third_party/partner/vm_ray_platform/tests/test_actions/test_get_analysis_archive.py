# Copyright 2026 VMRay GmbH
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

import base64
from typing import TYPE_CHECKING

import pytest
from integration_testing.set_meta import set_metadata
from soar_sdk.ScriptResult import EXECUTION_STATE_FAILED
from TIPCommon.base.action import ExecutionState

from ...actions import get_analysis_archive
from ..common import CONFIG_PATH
from . import support

if TYPE_CHECKING:
    import types

    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

SAMPLE_ID = "1234"
MISSING_IDS_MESSAGE = "One of 'Sample ID' or 'Analysis ID' parameter must be set to run this action."
ANALYSIS_ID = "77"
SUBMISSION_ID = 9
ARCHIVE_PATH = "/rest/analysis/77/archive"
SUBMISSIONS_PATH = "/rest/submission/sample/1234"
ANALYSES_PATH = "/rest/analysis/submission/9"
ARCHIVE_BYTES = support.zip_bytes({"logs/summary.json": b"{}"})
BIG_ARCHIVE_BYTES = b"\x00" * 5_100_000
DOWNLOAD_LINK = "https://vmray.example.com/user/analysis/download?id=77"
SUBMISSIONS = [
    {"submission_id": 8, "submission_finished": False, "submission_verdict": "malicious"},
    {"submission_id": 7, "submission_finished": True, "submission_verdict": "clean"},
    {"submission_id": SUBMISSION_ID, "submission_finished": True, "submission_verdict": "malicious"},
]
ANALYSES = [{"analysis_id": 77}, {"analysis_id": 78}]


@pytest.fixture(autouse=True)
def _vmray_test_environment(monkeypatch: pytest.MonkeyPatch, script_session: VMRaySession) -> None:
    """Serve binary downloads with a ``.data`` attribute and reset shared config state."""
    support.install_raw_data_shim(monkeypatch)
    support.reset_vmray_config(monkeypatch)


@pytest.fixture
def siemplify_calls(monkeypatch: pytest.MonkeyPatch) -> types.SimpleNamespace:
    """Record the SDK calls that would reach the platform."""
    return support.record_siemplify_calls(monkeypatch)


class TestGetAnalysisArchiveByAnalysisId:
    """Tests for the Get Analysis Archive action when an Analysis ID is given."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": ANALYSIS_ID})
    def test_success_attaches_archive_and_adds_download_link(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A small archive is attached (base64) to the result together with a download link."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add("GET", ARCHIVE_PATH, raw=ARCHIVE_BYTES)

        get_analysis_archive.main()

        assert script_session.request_history[-1].request.url.path == ARCHIVE_PATH
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == f"Analysis archive retrieved successfully for {ANALYSIS_ID}."
        assert siemplify_calls.result_add_link.calls[0][0] == ("Download Analysis Archive", DOWNLOAD_LINK)
        kwargs = siemplify_calls.result_add_attachment.calls[0][1]
        assert kwargs["title"] == "Analysis Archive"
        assert kwargs["filename"] == f"analysis_archive_{ANALYSIS_ID}.zip"
        assert base64.b64decode(kwargs["file_contents"]) == ARCHIVE_BYTES

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": ANALYSIS_ID})
    def test_archive_over_size_limit_is_not_attached_but_link_is_added(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """An archive of 5 MB or more completes with a size note, a link and no attachment."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add("GET", ARCHIVE_PATH, raw=BIG_ARCHIVE_BYTES)

        get_analysis_archive.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == (
            f"Analysis archive retrieved successfully for {ANALYSIS_ID}. But file size is bigger than 5MB."
        )
        assert len(siemplify_calls.result_add_link.calls) == 1
        assert siemplify_calls.result_add_attachment.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": ANALYSIS_ID})
    def test_failure_when_archive_download_returns_http_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """An HTTP error on the archive endpoint fails the action without link or attachment."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", ARCHIVE_PATH, status_code=404, message="Not found")

        get_analysis_archive.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"Error occurred when retrieving analysis archive for analysis {ANALYSIS_ID}"
        )
        assert siemplify_calls.result_add_link.calls == []
        assert siemplify_calls.result_add_attachment.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": ANALYSIS_ID})
    def test_failure_when_server_rejects_credentials(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing health check aborts the action; the message names the (empty) sample ID."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        get_analysis_archive.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith("Error occurred when retrieving analysis archive")
        assert "Invalid API key" in action_output.results.output_message


class TestGetAnalysisArchiveBySampleId:
    """Tests for the Get Analysis Archive action when only a Sample ID is given."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_success_uses_first_finished_suitable_submission_and_its_first_analysis(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """Unfinished and clean submissions are skipped; the first analysis of the match is downloaded."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSIONS_PATH, SUBMISSIONS)
        vmray.add_ok("GET", ANALYSES_PATH, ANALYSES)
        vmray.add("GET", ARCHIVE_PATH, raw=ARCHIVE_BYTES)

        get_analysis_archive.main()

        paths = [item.request.url.path for item in script_session.request_history]
        assert paths[-3:] == [SUBMISSIONS_PATH, ANALYSES_PATH, ARCHIVE_PATH]
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == f"Analysis archive retrieved successfully for {ANALYSIS_ID}."
        assert siemplify_calls.result_add_attachment.calls[0][1]["filename"] == f"analysis_archive_{ANALYSIS_ID}.zip"

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_archive_over_size_limit_is_not_attached(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """The size limit also applies on the Sample ID path."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSIONS_PATH, SUBMISSIONS)
        vmray.add_ok("GET", ANALYSES_PATH, ANALYSES)
        vmray.add("GET", ARCHIVE_PATH, raw=BIG_ARCHIVE_BYTES)

        get_analysis_archive.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message.endswith("But file size is bigger than 5MB.")
        assert siemplify_calls.result_add_attachment.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_sample_has_no_submissions(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing submissions lookup reports that no submission was found."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", SUBMISSIONS_PATH, status_code=404)

        get_analysis_archive.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == f"No submission was found for sample {SAMPLE_ID}"

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_no_submission_is_finished_with_selected_verdict(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Only finished malicious/suspicious submissions are suitable."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSIONS_PATH, SUBMISSIONS[:2])

        get_analysis_archive.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == f"No suitable submission was found for sample {SAMPLE_ID}"

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_submission_analyses_cannot_be_retrieved(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 404 on the analyses lookup reports that no analyses were found for the submission."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSIONS_PATH, SUBMISSIONS)
        vmray.add_error("GET", ANALYSES_PATH, status_code=404)

        get_analysis_archive.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == f"No analyses was found for submission {SUBMISSION_ID}"

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    @pytest.mark.parametrize(
        "failing_path",
        [
            pytest.param(SUBMISSIONS_PATH, id="submissions"),
            pytest.param(ANALYSES_PATH, id="analyses"),
            pytest.param(ARCHIVE_PATH, id="archive"),
        ],
    )
    def test_failure_names_the_real_reason_when_a_lookup_returns_a_server_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        failing_path: str,
    ) -> None:
        """A 500 on any lookup is reported with VMRay's reason, never as 'not found'."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", failing_path, status_code=500, message="vmray says boom")
        for path, body in ((SUBMISSIONS_PATH, SUBMISSIONS), (ANALYSES_PATH, ANALYSES)):
            if path != failing_path:
                vmray.add_ok("GET", path, body)

        get_analysis_archive.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"Error occurred when retrieving analysis archive for sample {SAMPLE_ID}. Error: vmray says boom"
        )

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_archive_download_fails(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A missing archive (404) on the Sample ID path fails the action."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSIONS_PATH, SUBMISSIONS)
        vmray.add_ok("GET", ANALYSES_PATH, ANALYSES)
        vmray.add_error("GET", ARCHIVE_PATH, status_code=404)

        get_analysis_archive.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.output_message == (
            f"Error occurred when retrieving analysis archive for analysis {ANALYSIS_ID}"
        )
        assert siemplify_calls.result_add_link.calls == []


class TestGetAnalysisArchiveParameters:
    """Tests for the parameter validation of the Get Analysis Archive action."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={})
    def test_failure_when_neither_sample_id_nor_analysis_id_is_given(
        self,
        monkeypatch: pytest.MonkeyPatch,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """Without either ID the action reports failure first (modelling the real ``end`` that exits)."""
        end_calls: list[tuple[str, bool, int]] = []

        def end(_self: object, message: str, result_value: bool, execution_state: int) -> None:
            end_calls.append((message, result_value, execution_state))
            raise SystemExit(0)

        # The SDK ships each module twice (``soar_sdk.X`` and the flat ``X``); the TIPCommon Action base class
        # uses the flat one, so both copies are patched.
        for module_prefix in ("soar_sdk.", ""):
            monkeypatch.setattr(f"{module_prefix}SiemplifyAction.SiemplifyAction.end", end)

        with pytest.raises(SystemExit):
            get_analysis_archive.main()

        assert end_calls == [(MISSING_IDS_MESSAGE, False, EXECUTION_STATE_FAILED)]
        assert script_session.request_history == []


class TestGetAnalysisArchiveEdgeCases:
    """Edge cases fixed in the second bug-fix pass."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={})
    def test_missing_ids_stop_after_a_single_end_call_even_if_end_does_not_exit(
        self,
        monkeypatch: pytest.MonkeyPatch,
        script_session: VMRaySession,
    ) -> None:
        """The action returns right after reporting the missing IDs instead of running on."""
        end_calls: list[tuple[str, bool, int]] = []
        for module_prefix in ("soar_sdk.", ""):
            monkeypatch.setattr(
                f"{module_prefix}SiemplifyAction.SiemplifyAction.end",
                lambda _self, message, result_value, execution_state: end_calls.append((
                    message,
                    result_value,
                    execution_state,
                )),
            )

        get_analysis_archive.main()

        assert end_calls == [(MISSING_IDS_MESSAGE, False, EXECUTION_STATE_FAILED)]
        assert script_session.request_history == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_empty_analysis_list_reports_no_analyses(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A submission with an empty analysis list is a clean 'no analyses' failure, not an IndexError."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSIONS_PATH, SUBMISSIONS)
        vmray.add_ok("GET", ANALYSES_PATH, [])

        get_analysis_archive.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == f"No analyses was found for submission {SUBMISSION_ID}"

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": ANALYSIS_ID})
    def test_unexpected_error_on_analysis_id_path_names_the_analysis(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """The error message names the analysis instead of 'sample None'."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        get_analysis_archive.main()

        assert action_output.results.output_message.startswith(
            f"Error occurred when retrieving analysis archive for analysis {ANALYSIS_ID}. Error:"
        )
        assert "sample None" not in action_output.results.output_message
