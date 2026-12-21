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

from ...actions import delete_tag_of_submission
from ..common import CONFIG_PATH

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

SUBMISSION_ID = "1001"
SUBMISSION_PATH = r"/rest/submission/1001"
TAG_PATH = r"/rest/submission/1001/tag"
OK_RESPONSE = {"result": "ok"}


def _json_result(action_output: MockActionOutput) -> list[dict]:
    """Return the JSON result of the action."""
    return action_output.results.json_output.json_result


class TestDeleteTagOfSubmission:
    """Tests for the Delete Tag of submission action."""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "phishing"},
    )
    def test_delete_tag_success_single_tag(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """The submission is checked, the tag is DELETEd, and the action completes."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSION_PATH, {"submission_id": 1001})
        vmray.add_ok("DELETE", TAG_PATH, OK_RESPONSE)

        delete_tag_of_submission.main()

        paths = [r.request.url.path for r in script_session.request_history]
        assert paths == ["/rest/system_info", SUBMISSION_PATH, TAG_PATH]
        assert "tag_name=phishing" in script_session.request_history[-1].request.url.geturl()
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == "Successfully removed tag: phishing from submission 1001."
        assert _json_result(action_output) == [
            {"Tag": "phishing", "SubmissionId": 1001, "Status": "success", "Result": OK_RESPONSE}
        ]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": " alpha , beta ,, "},
    )
    def test_delete_tag_success_multiple_tags_are_trimmed(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Comma-separated tags are trimmed and one DELETE is made per tag."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSION_PATH, {})
        vmray.add_ok("DELETE", TAG_PATH, OK_RESPONSE)

        delete_tag_of_submission.main()

        deletes = [r for r in script_session.request_history if r.request.url.path == TAG_PATH]
        assert len(deletes) == 2
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert [item["Tag"] for item in _json_result(action_output)] == ["alpha", "beta"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "good, bad tag"},
    )
    def test_delete_tag_partial_success_when_one_tag_is_invalid(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """An invalid tag is reported as failed while the valid one still completes the action."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSION_PATH, {})
        vmray.add_ok("DELETE", TAG_PATH, OK_RESPONSE)

        delete_tag_of_submission.main()

        results = _json_result(action_output)
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert [item["Status"] for item in results] == ["success", "failed"]
        assert "Failed to remove tag: bad tag from submission 1001." in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "phishing"},
    )
    def test_delete_tag_failure_when_submission_not_found(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 404 on the submission lookup is reported and no DELETE is attempted."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", SUBMISSION_PATH, status_code=404, message="not found")

        delete_tag_of_submission.main()

        assert all(r.request.url.path != TAG_PATH for r in script_session.request_history)
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "Submission 1001 was not found."

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "missing"},
    )
    def test_delete_tag_failure_when_tag_not_on_submission(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 404 on the DELETE call is reported as tag not found."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSION_PATH, {})
        vmray.add_error("DELETE", TAG_PATH, status_code=404, message="no such tag")

        delete_tag_of_submission.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "Tag 'missing' was not found on submission 1001."

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "phishing"},
    )
    def test_delete_tag_failure_when_server_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 500 on the DELETE call is reported as a failed tag."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", SUBMISSION_PATH, {})
        vmray.add_error("DELETE", TAG_PATH, status_code=500, message="boom")

        delete_tag_of_submission.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Failed to remove tag: phishing from submission 1001." in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "abc", "Tag Name": "phishing"},
    )
    def test_delete_tag_failure_when_submission_id_not_integer(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """A non-integer Submission ID fails before any request is made."""
        delete_tag_of_submission.main()

        assert script_session.request_history == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.output_message == "Please enter a valid integer value for 'Submission ID'."

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": ",  ,"},
    )
    def test_delete_tag_failure_when_tag_list_is_blank(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """A Tag Name with no real tags fails before any request is made."""
        delete_tag_of_submission.main()

        assert script_session.request_history == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.output_message == "Please provide at least one value in 'Tag Name'."

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": SUBMISSION_ID, "Tag Name": "phishing"},
    )
    def test_delete_tag_failure_when_healthcheck_fails(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing healthcheck produces the common action error message."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        delete_tag_of_submission.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Invalid API key" in action_output.results.output_message
