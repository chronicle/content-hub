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

import json
from typing import TYPE_CHECKING

import pytest
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import get_child_samples
from ..common import CONFIG_PATH
from . import support

if TYPE_CHECKING:
    import types

    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

SAMPLE_ID = "1234"
PARENT_PATH = "/rest/sample/1234"
ANY_CHILD_PATH = r"/rest/sample/\d+"
WEBIF_URL = "https://vmray.example.com/user/sample/view?id=%d"
NOT_FOUND_MESSAGE = f"No child sample for {SAMPLE_ID} was found in VMRay database."
LOOKUP_FAILED_MESSAGE = f"Failed to retrieve child samples for {SAMPLE_ID} from VMRay."
ERROR_MESSAGE = f"Error occurred when retrieving child samples for {SAMPLE_ID}."


def _relation(child_id: int, verdict: str = "malicious", relation_type: str = "extracted_file") -> dict:
    """Build a VMRay sample-to-child relation record."""
    return {
        "relation_child_sample_id": child_id,
        "relation_child_sample_verdict": verdict,
        "relation_type": relation_type,
    }


def _sample(sample_id: int, relations: list[dict] | None = None) -> dict:
    """Build the raw VMRay sample record used for a parent or a child lookup."""
    return {
        "sample_id": sample_id,
        "sample_filename": f"file_{sample_id}.exe",
        "sample_type": "Windows Exe (x86-32)",
        "sample_sha256hash": f"{sample_id:x}".rjust(64, "0"),
        "sample_webif_url": WEBIF_URL % sample_id,
        "sample_child_relations": relations or [],
    }


def _child(sample_id: int, verdict: str = "malicious") -> dict:
    """Build the child entry the action reports for a child with full details."""
    return {
        "sample_id": sample_id,
        "verdict": verdict,
        "relation_type": "extracted_file",
        "depth": 1,
        "parent_sample_id": 1234,
        "filename": f"file_{sample_id}.exe",
        "type": "Windows Exe (x86-32)",
        "sha256": f"{sample_id:x}".rjust(64, "0"),
        "web_url": WEBIF_URL % sample_id,
    }


@pytest.fixture(autouse=True)
def _vmray_test_environment(monkeypatch: pytest.MonkeyPatch, script_session: VMRaySession) -> None:
    """Reset shared VMRayConfig state for every test."""
    support.reset_vmray_config(monkeypatch)


@pytest.fixture
def siemplify_calls(monkeypatch: pytest.MonkeyPatch) -> types.SimpleNamespace:
    """Record the SDK calls that would reach the platform."""
    return support.record_siemplify_calls(monkeypatch)


def _json_result(action_output: MockActionOutput) -> dict:
    """Return the action's JSON result as a dict."""
    result = action_output.results.json_output.json_result
    return json.loads(result) if isinstance(result, str) else result


def _register_parent_with_children(vmray: VMRay, relations: list[dict]) -> None:
    """Register the health check, the parent sample and a detail record for every child."""
    vmray.add_ok("GET", "/rest/system_info", {})
    vmray.add_ok("GET", PARENT_PATH, _sample(1234, relations))
    for relation in relations:
        child_id = relation["relation_child_sample_id"]
        vmray.add_ok("GET", f"/rest/sample/{child_id}", _sample(child_id))


class TestGetChildSamples:
    """Tests for the Get Child Samples action."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_success_returns_children_with_details_and_creates_insight_by_default(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """Direct children get their filename/type/hash/link and a case insight is created by default."""
        _register_parent_with_children(vmray, [_relation(101), _relation(102, verdict="clean")])

        get_child_samples.main()

        paths = [item.request.url.path for item in script_session.request_history]
        assert paths[-3:] == [PARENT_PATH, "/rest/sample/101", "/rest/sample/102"]
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == f"Child samples retrieved successfully for {SAMPLE_ID}"
        children = [_child(101), _child(102, verdict="clean")]
        assert _json_result(action_output) == {
            "child_samples": children,
            "child_samples_json": children,
            "child_count": 2,
        }
        assert len(siemplify_calls.create_case_insight.calls) == 1

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_insight_lists_children_worst_verdict_first_with_matching_severity(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """The insight is titled after the sample, sorted worst verdict first, and takes the worst severity."""
        _register_parent_with_children(vmray, [_relation(101, verdict="clean"), _relation(102, verdict="malicious")])

        get_child_samples.main()

        kwargs = siemplify_calls.create_case_insight.calls[0][1]
        assert kwargs["title"] == f"VMRay Child Samples for Sample {SAMPLE_ID}"
        assert kwargs["severity"] == 2
        assert kwargs["entity_identifier"] == ""
        content = kwargs["content"]
        assert "2 child samples found (all direct children)" in content
        assert "file_101.exe" in content
        assert WEBIF_URL % 102 in content
        assert content.index("file_102.exe") < content.index("file_101.exe")

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create Insight": "false"},
    )
    def test_no_insight_when_create_insight_is_off(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """With 'Create Insight' off the children are still returned but no insight is written."""
        _register_parent_with_children(vmray, [_relation(101)])

        get_child_samples.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert len(_json_result(action_output)["child_samples"]) == 1
        assert siemplify_calls.create_case_insight.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_insight_failure_is_reported_as_warning_but_action_completes(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A rejected insight keeps the action COMPLETED and appends a WARNING."""
        _register_parent_with_children(vmray, [_relation(101)])
        siemplify_calls.create_case_insight.side_effect = RuntimeError("insight rejected")

        get_child_samples.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == (
            f"Child samples retrieved successfully for {SAMPLE_ID} "
            "WARNING: Child samples insight creation failed. Error: insight rejected"
        )

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_duplicate_relations_and_self_references_are_reported_once(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A child repeated per relation is reported once and the parent is never its own child."""
        _register_parent_with_children(
            vmray,
            [_relation(101), _relation(101, relation_type="dropped_file"), _relation(1234)],
        )

        get_child_samples.main()

        assert [child["sample_id"] for child in _json_result(action_output)["child_samples"]] == [101]

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failed_child_lookup_keeps_entry_with_empty_details(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """When a child's own lookup fails the relation data is kept and the details are None."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", PARENT_PATH, _sample(1234, [_relation(101)]))
        vmray.add_error("GET", "/rest/sample/101", status_code=500)

        get_child_samples.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert _json_result(action_output)["child_samples"] == [
            {
                "sample_id": 101,
                "verdict": "malicious",
                "relation_type": "extracted_file",
                "depth": 1,
                "parent_sample_id": 1234,
                "filename": None,
                "type": None,
                "sha256": None,
                "web_url": None,
            }
        ]

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_only_direct_children_are_followed_by_default(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """The action uses max depth 1: children of children are not reported nor requested."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", PARENT_PATH, _sample(1234, [_relation(101)]))
        vmray.add_ok("GET", "/rest/sample/101", _sample(101, [_relation(201)]))
        vmray.add_ok("GET", "/rest/sample/201", _sample(201))

        get_child_samples.main()

        paths = [item.request.url.path for item in script_session.request_history]
        assert "/rest/sample/201" not in paths
        assert [child["sample_id"] for child in _json_result(action_output)["child_samples"]] == [101]

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_children_are_capped_at_200(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """More than 200 children are truncated to the safety limit and the action still succeeds."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", PARENT_PATH, _sample(1234, [_relation(1000 + index) for index in range(201)]))
        vmray.add_ok("GET", ANY_CHILD_PATH, _sample(1))

        get_child_samples.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert len(_json_result(action_output)["child_samples"]) == 200

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_insight_table_is_limited_to_50_rows_with_a_note(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """With 51 children the insight shows 50 rows plus a '+1 more' note while the JSON keeps all 51."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", PARENT_PATH, _sample(1234, [_relation(1000 + index) for index in range(51)]))
        vmray.add_ok("GET", ANY_CHILD_PATH, _sample(1))

        get_child_samples.main()

        assert len(_json_result(action_output)["child_samples"]) == 51
        assert "+1 more child sample(s) in VMRay" in siemplify_calls.create_case_insight.calls[0][1]["content"]

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_sample_has_no_children(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A sample without children fails the action, writes no insight and still publishes empty playbook fields."""
        _register_parent_with_children(vmray, [])

        get_child_samples.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == NOT_FOUND_MESSAGE
        assert _json_result(action_output) == {"child_samples": [], "child_samples_json": {}, "child_count": 0}
        assert siemplify_calls.create_case_insight.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_parent_sample_lookup_returns_http_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failed parent lookup is reported as a retrieval failure, not as 'no children'."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", PARENT_PATH, status_code=404, message="Not found")

        get_child_samples.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == LOOKUP_FAILED_MESSAGE

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_server_rejects_credentials(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing health check aborts the action with the VMRay error in the message."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        get_child_samples.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == f"{ERROR_MESSAGE} Error: Invalid API key"

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={})
    def test_missing_sample_id_is_rejected_before_calling_vmray(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """The mandatory 'Sample ID' parameter is validated by the SDK before any request is sent."""
        with pytest.raises(Exception, match="Missing mandatory parameter Sample ID"):
            get_child_samples.main()

        assert script_session.request_history == []
