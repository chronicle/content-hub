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

from typing import TYPE_CHECKING

import pytest
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import get_sample_screenshots
from ...core.conf import GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME
from ..common import CONFIG_PATH
from . import support

if TYPE_CHECKING:
    import types

    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

ANALYSIS_PATH = "/rest/analysis/77"
ARCHIVE_PATH = "/rest/analysis/77/archive"
SECOND_ANALYSIS_PATH = "/rest/analysis/78"
SECOND_ARCHIVE_PATH = "/rest/analysis/78/archive"
SUBMISSION_ANALYSES_PATH = "/rest/analysis/submission/9"
PNG_BYTES = b"\x89PNG dummy"
SCREENSHOTS_ZIP = support.zip_bytes({"shot1.png": PNG_BYTES, "shot2.jpg": b"jpeg dummy", "notes.txt": b"skip"})
SINGLE_SHOT_ZIP = support.zip_bytes({"only.png": PNG_BYTES})
NO_IMAGES_ZIP = support.zip_bytes({"notes.txt": b"no images here"})
EMPTY_ZIP = support.zip_bytes({})
MANY_SHOTS_ZIP = support.zip_bytes({f"shot{index}.png": PNG_BYTES for index in range(21)})
ANALYSIS_DATA = {"analysis_sample_id": 5}
SECOND_ANALYSIS_DATA = {"analysis_sample_id": 6}
NO_SCREENSHOTS_MESSAGE = "No screenshots are available for Analysis ID 77."


@pytest.fixture(autouse=True)
def _vmray_test_environment(monkeypatch: pytest.MonkeyPatch, script_session: VMRaySession) -> None:
    """Serve binary downloads with a ``.data`` attribute and reset shared config state."""
    support.install_raw_data_shim(monkeypatch)
    support.reset_vmray_config(monkeypatch)


@pytest.fixture
def siemplify_calls(monkeypatch: pytest.MonkeyPatch) -> types.SimpleNamespace:
    """Record the SDK calls that would reach the platform, keeping attachment content."""
    return support.record_siemplify_calls(monkeypatch, read_attachment_files=True)


def _register_analysis(vmray: VMRay, archive: bytes | None = None) -> None:
    """Register the health check, analysis 77 and (optionally) its screenshots archive."""
    vmray.add_ok("GET", "/rest/system_info", {})
    vmray.add_ok("GET", ANALYSIS_PATH, ANALYSIS_DATA)
    if archive is not None:
        vmray.add("GET", ARCHIVE_PATH, raw=archive)


class TestGetSampleScreenshotsByAnalysis:
    """Tests for the Get Sample Screenshots action with an Analysis ID."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": " 77 "})
    def test_success_counts_images_and_attaches_zip_to_case_wall(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """Only image entries are counted; the zip is attached as a non-favorite and no insight is created."""
        _register_analysis(vmray, SCREENSHOTS_ZIP)

        get_sample_screenshots.main()

        paths = [item.request.url.path for item in script_session.request_history]
        assert paths[-2:] == [ANALYSIS_PATH, ARCHIVE_PATH]
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == "Found 2 screenshot(s) from 1 analysis(es)."
        args, kwargs = siemplify_calls.add_attachment.calls[0]
        assert args[0].rsplit("/", 1)[1] == "vmrayplatform_screenshots_77.zip"
        assert kwargs == {"description": "Screenshots archive (sample_id=5 analysis_id=77)", "is_favorite": False}
        assert siemplify_calls.add_attachment.file_contents == [SCREENSHOTS_ZIP]
        assert siemplify_calls.create_case_insight.calls == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Analysis ID": "77", "Attach ZIP Archive": "false"},
    )
    def test_zip_is_not_attached_when_attach_zip_archive_is_off(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """With 'Attach ZIP Archive' off the screenshots are still counted but nothing is attached."""
        _register_analysis(vmray, SCREENSHOTS_ZIP)

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == "Found 2 screenshot(s) from 1 analysis(es)."
        assert siemplify_calls.add_attachment.calls == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Analysis ID": "77", "Create Insight": "true"},
    )
    def test_create_insight_embeds_screenshots_with_their_captions(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """'Create Insight' writes one general insight embedding each image as a data URI."""
        _register_analysis(vmray, SCREENSHOTS_ZIP)

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert len(siemplify_calls.create_case_insight.calls) == 1
        kwargs = siemplify_calls.create_case_insight.calls[0][1]
        assert kwargs["title"] == "VMRay Screenshots"
        assert kwargs["severity"] == 1
        assert kwargs["entity_identifier"] == ""
        assert "2 screenshots" in kwargs["content"]
        assert "sample_id=5" in kwargs["content"]
        assert "shot1.png" in kwargs["content"]
        assert "data:image/jpeg;base64," in kwargs["content"]
        assert "Showing" not in kwargs["content"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Analysis ID": "77", "Create Insight": "true"},
    )
    def test_create_insight_caps_embedded_images_but_counts_all(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """More than 20 images: all are counted, only 20 are embedded and a note explains the cap."""
        _register_analysis(vmray, MANY_SHOTS_ZIP)

        get_sample_screenshots.main()

        assert action_output.results.output_message == "Found 21 screenshot(s) from 1 analysis(es)."
        content = siemplify_calls.create_case_insight.calls[0][1]["content"]
        assert "Showing 20 of 21 screenshot(s) below" in content
        assert content.count("data:image/png;base64,") == 20

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Analysis ID": "77", "Create Insight": "true"},
    )
    def test_insight_failure_is_reported_as_issue_but_action_completes(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A rejected insight keeps the action COMPLETED and appends an 'Issues' suffix."""
        _register_analysis(vmray, SINGLE_SHOT_ZIP)
        siemplify_calls.create_case_insight.side_effect = RuntimeError("insight rejected")

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == (
            "Found 1 screenshot(s) from 1 analysis(es). Issues: Insight creation failed. Error: insight rejected"
        )

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": "77"})
    def test_attachment_failure_does_not_fail_the_action(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A failing case-wall attachment is only logged; the images are still counted."""
        _register_analysis(vmray, SINGLE_SHOT_ZIP)
        siemplify_calls.add_attachment.side_effect = RuntimeError("attach rejected")

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == "Found 1 screenshot(s) from 1 analysis(es)."

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": "77", "Create Insight": "true"})
    def test_failure_when_analysis_has_no_screenshots_archive(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A 404 on the screenshots archive fails the action and lists the reason; no insight is created."""
        _register_analysis(vmray)
        vmray.add_error("GET", ARCHIVE_PATH, status_code=404)

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"No screenshots could be found for any of the 1 analysis(es). Issues: {NO_SCREENSHOTS_MESSAGE}"
        )
        assert siemplify_calls.create_case_insight.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": "77"})
    def test_failure_when_archive_is_an_empty_zip(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A 200 response with an empty zip is treated as 'no screenshots' and nothing is attached."""
        _register_analysis(vmray, EMPTY_ZIP)

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert NO_SCREENSHOTS_MESSAGE in action_output.results.output_message
        assert siemplify_calls.add_attachment.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": "77"})
    def test_failure_when_archive_contains_no_images(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A zip without image entries is not attached and yields a FAILED 'no images' result."""
        _register_analysis(vmray, NO_IMAGES_ZIP)

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            "No screenshots could be found for any of the 1 analysis(es). "
            "Issues: No screenshot images were found for sample_id=5 analysis_id=77."
        )
        assert siemplify_calls.add_attachment.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": "77"})
    def test_failure_when_analysis_does_not_exist(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 404 on the analysis lookup fails the action with the analysis-not-found message."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", ANALYSIS_PATH, status_code=404)

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "No analysis could be found for Analysis ID 77."

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": "77"})
    def test_failure_when_archive_download_returns_server_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A non-404 HTTP error on the archive endpoint fails with the common error message."""
        _register_analysis(vmray)
        vmray.add_error("GET", ARCHIVE_PATH, status_code=500, message="boom")

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith(
            f'Error executing action "{GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME}". Reason:'
        )

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": "77"})
    def test_failure_when_server_rejects_credentials(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing health check aborts the action with the VMRay error in the message."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith(
            f'Error executing action "{GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME}". Reason:'
        )
        assert "Invalid API key" in action_output.results.output_message


class TestGetSampleScreenshotsBySubmission:
    """Tests for the Get Sample Screenshots action with a Submission ID."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Submission ID": "9"})
    def test_success_processes_every_analysis_of_the_submission(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """Screenshots of the main and the child analysis are summed and each zip is attached."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok(
            "GET",
            SUBMISSION_ANALYSES_PATH,
            [
                {"analysis_id": 77, "analysis_sample_id": 5},
                {"analysis_id": 78, "analysis_sample_id": 6},
            ],
        )
        vmray.add_ok("GET", ANALYSIS_PATH, ANALYSIS_DATA)
        vmray.add("GET", ARCHIVE_PATH, raw=SCREENSHOTS_ZIP)
        vmray.add_ok("GET", SECOND_ANALYSIS_PATH, SECOND_ANALYSIS_DATA)
        vmray.add("GET", SECOND_ARCHIVE_PATH, raw=SINGLE_SHOT_ZIP)

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == "Found 3 screenshot(s) from 2 analysis(es)."
        descriptions = [call[1]["description"] for call in siemplify_calls.add_attachment.calls]
        assert descriptions == [
            "Screenshots archive (sample_id=5 analysis_id=77)",
            "Screenshots archive (sample_id=6 analysis_id=78)",
        ]

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Submission ID": "9"})
    def test_partial_success_when_one_analysis_has_no_screenshots(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """One analysis without screenshots does not fail the action but is listed under 'Issues'."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSION_ANALYSES_PATH, [{"analysis_id": 77}, {"analysis_id": 78}])
        vmray.add_ok("GET", ANALYSIS_PATH, ANALYSIS_DATA)
        vmray.add_error("GET", ARCHIVE_PATH, status_code=404)
        vmray.add_ok("GET", SECOND_ANALYSIS_PATH, SECOND_ANALYSIS_DATA)
        vmray.add("GET", SECOND_ARCHIVE_PATH, raw=SINGLE_SHOT_ZIP)

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == (
            f"Found 1 screenshot(s) from 2 analysis(es). Issues: {NO_SCREENSHOTS_MESSAGE}"
        )

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Submission ID": "9"})
    def test_failure_when_submission_has_no_analyses(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """An empty analyses list fails with a zero-analysis message."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSION_ANALYSES_PATH, [])

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "No screenshots could be found for any of the 0 analysis(es)."

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Submission ID": "9"})
    def test_failure_when_submission_analyses_are_not_found(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 404 on the analyses lookup (VMRay has none) is treated like an empty list."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", SUBMISSION_ANALYSES_PATH, status_code=404)

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.output_message == "No screenshots could be found for any of the 0 analysis(es)."

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Submission ID": "9"})
    def test_failure_when_submission_analyses_lookup_returns_a_server_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A server error on the analyses lookup fails with VMRay's reason, not 'no screenshots'."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", SUBMISSION_ANALYSES_PATH, status_code=500, message="vmray says boom")

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "vmray says boom" in action_output.results.output_message
        assert "No screenshots could be found" not in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "9", "Analysis ID": "77"},
    )
    def test_submission_id_takes_precedence_over_analysis_id(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """When both IDs are given the submission's analyses are used and the Analysis ID is not looked up alone."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSION_ANALYSES_PATH, [{"analysis_id": 78}])
        vmray.add_ok("GET", SECOND_ANALYSIS_PATH, SECOND_ANALYSIS_DATA)
        vmray.add("GET", SECOND_ARCHIVE_PATH, raw=SINGLE_SHOT_ZIP)

        get_sample_screenshots.main()

        paths = [item.request.url.path for item in script_session.request_history]
        assert ARCHIVE_PATH not in paths
        assert action_output.results.output_message == "Found 1 screenshot(s) from 1 analysis(es)."


class TestGetSampleScreenshotsParameters:
    """Tests for the parameter validation of the Get Sample Screenshots action."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={})
    def test_failure_when_neither_analysis_id_nor_submission_id_is_given(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """Without either ID the action fails before calling VMRay."""
        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "Please provide either 'Analysis ID' or 'Submission ID'."
        assert script_session.request_history == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": "abc"})
    def test_failure_when_analysis_id_is_not_an_integer(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """A non-numeric Analysis ID is rejected before calling VMRay."""
        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.output_message == "Please enter a valid integer value for 'Analysis ID'."
        assert script_session.request_history == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Submission ID": "9.5"})
    def test_failure_when_submission_id_is_not_an_integer(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """A non-integer Submission ID is rejected before calling VMRay."""
        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.output_message == "Please enter a valid integer value for 'Submission ID'."
        assert script_session.request_history == []


class TestGetSampleScreenshotsInvalidArchive:
    """An archive that cannot be read must not be attached to the case."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Analysis ID": "77"})
    def test_invalid_zip_is_reported_and_not_attached(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A corrupt archive is rejected by the API manager as 'no screenshots' and never attached."""
        _register_analysis(vmray, b"this is not a zip file")

        get_sample_screenshots.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert NO_SCREENSHOTS_MESSAGE in action_output.results.output_message
        assert siemplify_calls.add_attachment.calls == []
