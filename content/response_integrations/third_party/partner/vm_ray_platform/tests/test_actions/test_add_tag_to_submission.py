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

from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import add_tag_to_submission
from ..common import CONFIG_PATH

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

SUBMISSION_ID = "1001"
TAG_PATH = r"/rest/submission/1001/tag"
OK_RESPONSE = {"result": "ok"}


def _json_result(action_output: MockActionOutput) -> list[dict]:
    """Return the parsed JSON result of the action."""
    return action_output.results.json_output.json_result


class TestAddTagToSubmission:
    """Tests for the Add Tag to submission action."""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "phishing"},
    )
    def test_add_tag_success_single_tag(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A valid tag is POSTed to the submission and the action completes."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", TAG_PATH, OK_RESPONSE)

        add_tag_to_submission.main()

        post = script_session.request_history[-1].request
        assert post.url.path == TAG_PATH
        assert "tag_name=phishing" in post.url.geturl()
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == "Successfully added tag: phishing to submission 1001."
        assert _json_result(action_output) == [
            {"Tag": "phishing", "SubmissionId": 1001, "Status": "success", "Result": OK_RESPONSE}
        ]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": " alpha , beta ,, "},
    )
    def test_add_tag_success_multiple_tags_are_trimmed(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Comma-separated tags are trimmed, empty entries dropped, and one call is made per tag."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", TAG_PATH, OK_RESPONSE)

        add_tag_to_submission.main()

        posts = [r for r in script_session.request_history if r.request.url.path == TAG_PATH]
        assert len(posts) == 2
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert [item["Tag"] for item in _json_result(action_output)] == ["alpha", "beta"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "good, bad tag"},
    )
    def test_add_tag_partial_success_when_one_tag_is_invalid(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A tag with a space fails validation while the valid tag still completes the action."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", TAG_PATH, OK_RESPONSE)

        add_tag_to_submission.main()

        results = _json_result(action_output)
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert [item["Status"] for item in results] == ["success", "failed"]
        assert "Failed to add tag: bad tag to submission 1001." in action_output.results.output_message
        assert "contains characters that are not allowed" in results[1]["Error"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "bad tag"},
    )
    def test_add_tag_failure_when_all_tags_invalid(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """When every tag fails validation no tag is posted and the action fails."""
        vmray.add_ok("GET", "/rest/system_info", {})

        add_tag_to_submission.main()

        assert all(r.request.url.path != TAG_PATH for r in script_session.request_history)
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Failed to add tag: bad tag" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "a" * 256},
    )
    def test_add_tag_failure_when_tag_exceeds_max_length(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A tag longer than 255 characters is rejected."""
        vmray.add_ok("GET", "/rest/system_info", {})

        add_tag_to_submission.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "exceeds the maximum length of 255 characters" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "not-a-number", "Tag Name": "phishing"},
    )
    def test_add_tag_failure_when_submission_id_not_integer(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """A non-integer Submission ID fails before any request is made."""
        add_tag_to_submission.main()

        assert script_session.request_history == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "Please enter a valid integer value for 'Submission ID'."

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": " , ,"},
    )
    def test_add_tag_failure_when_tag_list_is_blank(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """A Tag Name made only of commas and spaces fails before any request is made."""
        add_tag_to_submission.main()

        assert script_session.request_history == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.output_message == "Please provide at least one value in 'Tag Name'."

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "phishing"},
    )
    def test_add_tag_failure_when_submission_not_found(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 404 from VMRay is reported per tag as submission not found."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("POST", TAG_PATH, status_code=404, message="not found")

        add_tag_to_submission.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Submission 1001 was not found." in action_output.results.output_message
        assert _json_result(action_output)[0]["Status"] == "failed"

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "phishing"},
    )
    def test_add_tag_failure_when_server_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 500 from the tag endpoint is reported as a failed tag."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("POST", TAG_PATH, status_code=500, message="boom")

        add_tag_to_submission.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Failed to add tag: phishing to submission 1001." in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "phishing"},
    )
    def test_add_tag_failure_when_healthcheck_fails(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing healthcheck produces the common action error message."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        add_tag_to_submission.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Invalid API key" in action_output.results.output_message
