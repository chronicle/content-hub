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

from ...actions import get_submission_result
from ..common import CONFIG_PATH

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

SUBMISSION_PATH = r"/rest/submission/1001"
ANALYSES_PATH = r"/rest/analysis/submission/1001"
SAMPLE_PATH = r"/rest/sample/5"
CHILD_SAMPLE_PATH = r"/rest/sample/6"
CHILD_SUBMISSIONS_PATH = r"/rest/submission/sample/6"
CHILD_ANALYSES_PATH = r"/rest/analysis/submission/2002"

SUBMISSION = {
    "submission_id": 1001,
    "submission_sample_id": 5,
    "submission_created": "2026-01-01T10:00:00",
    "submission_finished": True,
    "submission_original_filename": "invoice.exe",
    "submission_sample_sha256": "a" * 64,
    "submission_score": 100,
    "submission_severity": "malicious",
    "submission_verdict": "malicious",
    "submission_webif_url": "https://vmray.example.com/user/sample/view?id=5",
    "submission_unparsed_field": "dropped",
}
ANALYSES = [
    {"analysis_id": 77, "analysis_sample_id": 5, "analysis_status": "finished", "analysis_verdict": "malicious"}
]
SAMPLE = {
    "sample_id": 5,
    "sample_verdict": "malicious",
    "sample_vti_score": 100,
    "sample_threat_names": ["Trojan.Example"],
    "sample_sha256hash": "a" * 64,
    "sample_child_relations": [],
}
SAMPLE_WITH_CHILD = {
    **SAMPLE,
    "sample_child_relations": [
        {
            "relation_child_sample_id": 6,
            "relation_child_sample_verdict": "suspicious",
            "relation_type": "extracted_file",
        }
    ],
}
CHILD_SAMPLE = {"sample_id": 6, "sample_verdict": "suspicious", "sample_sha256hash": "b" * 64}
CHILD_SUBMISSION = {"submission_id": 2002, "submission_sample_id": 6}
CHILD_ANALYSES = [
    {"analysis_id": 88, "analysis_sample_id": 6, "analysis_status": "finished", "analysis_verdict": "suspicious"}
]


@pytest.fixture
def insights(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """Record the case insights the action creates instead of calling the SOAR API."""
    calls: list[dict] = []
    # The SDK ships each module twice (``soar_sdk.X`` and the flat ``X``); the TIPCommon Action base class builds
    # its SiemplifyAction from the flat one, so both copies are patched.
    for module_prefix in ("soar_sdk.", ""):
        monkeypatch.setattr(
            f"{module_prefix}SiemplifyAction.SiemplifyAction.create_case_insight",
            lambda self, **kwargs: calls.append(kwargs) or True,
        )
    return calls


def _register_flat_submission(vmray: VMRay) -> None:
    """Register the endpoints needed to fetch a submission without a hierarchy."""
    vmray.add_ok("GET", "/rest/system_info", {})
    vmray.add_ok("GET", SUBMISSION_PATH, SUBMISSION)


def _register_hierarchy(vmray: VMRay, sample: dict) -> None:
    """Register the endpoints needed to build the submission hierarchy."""
    _register_flat_submission(vmray)
    vmray.add_ok("GET", ANALYSES_PATH, ANALYSES)
    vmray.add_ok("GET", SAMPLE_PATH, sample)


class TestGetSubmissionResult:
    """Tests for the Get Submission Result action."""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "1001", "Include Hierarchy": "false", "Create Insight": "false"},
    )
    def test_get_submission_result_success_without_hierarchy(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        insights: list[dict],
    ) -> None:
        """Without hierarchy only the parsed submission is returned and no insight is created."""
        _register_flat_submission(vmray)

        get_submission_result.main()

        paths = [r.request.url.path for r in script_session.request_history]
        assert paths == ["/rest/system_info", SUBMISSION_PATH]
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == "Submission info retrieved successfully for 1001"
        result = action_output.results.json_output.json_result
        assert set(result) == {"submission"}
        assert result["submission"]["submission_id"] == 1001
        assert "submission_unparsed_field" not in result["submission"]
        assert insights == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "1001", "Include Hierarchy": "true", "Create Insight": "false"},
    )
    def test_get_submission_result_success_with_hierarchy_and_no_children(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """The hierarchy contains the submission with its analyses, the parent sample and no children."""
        _register_hierarchy(vmray, SAMPLE)

        get_submission_result.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == "Submission info retrieved successfully for 1001"
        hierarchy = action_output.results.json_output.json_result["submission_hierarchy"]
        assert hierarchy["children"] == []
        assert hierarchy["sample"]["sample_id"] == 5
        assert hierarchy["submission"]["analyses"] == [
            {"analysis_id": 77, "sample_id": 5, "status": "finished", "verdict": "malicious"}
        ]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "1001", "Include Hierarchy": "true", "Create Insight": "false"},
    )
    def test_get_submission_result_success_with_child_sample(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A child sample is expanded with its submissions and analyses and counted in the message."""
        _register_hierarchy(vmray, SAMPLE_WITH_CHILD)
        vmray.add_ok("GET", CHILD_SAMPLE_PATH, CHILD_SAMPLE)
        vmray.add_ok("GET", CHILD_SUBMISSIONS_PATH, [CHILD_SUBMISSION])
        vmray.add_ok("GET", CHILD_ANALYSES_PATH, CHILD_ANALYSES)

        get_submission_result.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == (
            "Submission info retrieved successfully for 1001 (with 1 child sample(s))"
        )
        child = action_output.results.json_output.json_result["submission_hierarchy"]["children"][0]
        assert child["sample"]["sample_id"] == 6
        assert child["submissions"][0]["submission_id"] == 2002
        assert child["submissions"][0]["analyses"][0]["analysis_id"] == 88

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "1001"},
    )
    def test_get_submission_result_creates_insight_by_default(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insights: list[dict],
    ) -> None:
        """Hierarchy and insight default to enabled, and the summary insight carries the verdict."""
        _register_hierarchy(vmray, SAMPLE)

        get_submission_result.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert len(insights) == 1
        assert insights[0]["title"] == "VMRay Summary for Submission 1001"
        assert insights[0]["triggered_by"] == "VMRayPlatform"
        assert insights[0]["entity_identifier"] == ""
        assert "invoice.exe" in insights[0]["content"]
        assert "Trojan.Example" in insights[0]["content"]
        assert "submission_hierarchy" in action_output.results.json_output.json_result

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "1001", "Include Hierarchy": "false", "Create Insight": "true"},
    )
    def test_get_submission_result_insight_failure_is_a_warning_only(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """If creating the insight raises, the action still completes with a warning appended."""

        def _raise(self: object, **kwargs: object) -> None:
            raise RuntimeError("insight api down")

        for module_prefix in ("soar_sdk.", ""):
            monkeypatch.setattr(f"{module_prefix}SiemplifyAction.SiemplifyAction.create_case_insight", _raise)
        _register_flat_submission(vmray)

        get_submission_result.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message.endswith(
            "WARNING: Summary insight creation failed. Error: insight api down"
        )

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "9999", "Include Hierarchy": "false", "Create Insight": "false"},
    )
    def test_get_submission_result_failure_when_submission_not_found(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insights: list[dict],
    ) -> None:
        """A 404 from VMRay is swallowed by the API layer and reported as not retrieved."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", r"/rest/submission/9999", status_code=404, message="not found")

        get_submission_result.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "Submission 9999 couldn't be retrieved from VMRay."
        assert insights == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "../etc/passwd", "Include Hierarchy": "false", "Create Insight": "false"},
    )
    def test_get_submission_result_rejects_a_non_integer_submission_id(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A Submission ID that is not an integer fails before any request is built from it."""
        vmray.add_ok("GET", "/rest/system_info", {})

        get_submission_result.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "valid integer" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "1001", "Include Hierarchy": "true", "Create Insight": "true"},
    )
    def test_get_submission_result_failure_when_hierarchy_submission_not_found(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insights: list[dict],
    ) -> None:
        """With hierarchy enabled a missing submission also fails and creates no insight."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", SUBMISSION_PATH, status_code=404, message="not found")

        get_submission_result.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "Submission 1001 couldn't be retrieved from VMRay."
        assert insights == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Submission ID": "1001"},
    )
    def test_get_submission_result_failure_when_healthcheck_fails(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing healthcheck fails the action and includes the error text."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        get_submission_result.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith(
            "Submission 1001 couldn't be retrieved from VMRay. Error:"
        )
        assert "Invalid API key" in action_output.results.output_message
