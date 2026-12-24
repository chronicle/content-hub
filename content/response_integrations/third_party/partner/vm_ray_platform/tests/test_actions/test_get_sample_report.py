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
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import get_sample_report
from ..common import CONFIG_PATH
from . import support

if TYPE_CHECKING:
    import types

    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

SAMPLE_ID = "1234"
REPORT_PATH = "/rest/sample/1234/report"
SAMPLE_PATH = "/rest/sample/1234"
PDF_BYTES = b"%PDF-1.4 dummy report"
WEBIF_URL = "https://vmray.example.com/user/sample/view?id=1234"
SAMPLE_DATA = [
    {
        "sample_id": 1234,
        "sample_verdict": "malicious",
        "sample_vti_score": 100,
        "sample_severity": "malicious",
        "sample_sha256hash": "a" * 64,
        "sample_webif_url": WEBIF_URL,
        "sample_classifications": ["Trojan"],
        "sample_threat_names": ["Evil.Gen"],
    }
]


@pytest.fixture(autouse=True)
def _vmray_test_environment(monkeypatch: pytest.MonkeyPatch, script_session: VMRaySession) -> None:
    """Serve binary downloads with a ``.data`` attribute and reset shared config state."""
    support.install_raw_data_shim(monkeypatch)
    support.reset_vmray_config(monkeypatch)


@pytest.fixture
def siemplify_calls(monkeypatch: pytest.MonkeyPatch) -> types.SimpleNamespace:
    """Record the SDK calls that would reach the platform, keeping attachment content."""
    return support.record_siemplify_calls(monkeypatch, read_attachment_files=True)


class TestGetSampleReport:
    """Tests for the Get Sample Report action."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_success_attaches_pdf_to_result_and_case_wall(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """The PDF is added to the action result (base64) and attached to the case wall as favorite."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add("GET", REPORT_PATH, raw=PDF_BYTES)

        get_sample_report.main()

        assert script_session.request_history[-1].request.url.path == REPORT_PATH
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == f"Sample report retrieved successfully for {SAMPLE_ID}"
        result_kwargs = siemplify_calls.result_add_attachment.calls[0][1]
        assert result_kwargs["title"] == "Sample PDF Report"
        assert result_kwargs["filename"] == f"sample_{SAMPLE_ID}.pdf"
        assert base64.b64decode(result_kwargs["file_contents"]) == PDF_BYTES
        args, kwargs = siemplify_calls.add_attachment.calls[0]
        assert Path(args[0]).name == f"vmrayplatform_sample_{SAMPLE_ID}.pdf"
        assert kwargs == {"description": f"PDF report for sample {SAMPLE_ID}", "is_favorite": True}
        assert siemplify_calls.add_attachment.file_contents == [PDF_BYTES]

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_temp_directory_is_removed_after_attaching(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """The temporary directory used for the PDF is deleted, not just the file."""
        created: list[str] = []
        real_mkdtemp = tempfile.mkdtemp

        def recording_mkdtemp(*args: object, **kwargs: object) -> str:
            path = real_mkdtemp(*args, **kwargs)
            created.append(path)
            return path

        monkeypatch.setattr(tempfile, "mkdtemp", recording_mkdtemp)
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add("GET", REPORT_PATH, raw=PDF_BYTES)

        get_sample_report.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert len(created) == 1
        assert not Path(created[0]).exists()

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_no_insight_created_by_default(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """Without 'Create Insight' no case insight is written."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add("GET", REPORT_PATH, raw=PDF_BYTES)

        get_sample_report.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert siemplify_calls.create_case_insight.calls == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create Insight": "true"},
    )
    def test_create_insight_summarises_sample_verdict_and_links_to_vmray(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """'Create Insight' creates one insight with the sample's verdict, threat names and VMRay link."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add("GET", REPORT_PATH, raw=PDF_BYTES)
        vmray.add_ok("GET", SAMPLE_PATH, SAMPLE_DATA)

        get_sample_report.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert len(siemplify_calls.create_case_insight.calls) == 1
        kwargs = siemplify_calls.create_case_insight.calls[0][1]
        assert kwargs["title"] == f"VMRay PDF Report for Sample {SAMPLE_ID}"
        assert kwargs["severity"] == 1
        assert "Evil.Gen" in kwargs["content"]
        assert "a" * 64 in kwargs["content"]
        assert WEBIF_URL in kwargs["content"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create Insight": "true"},
    )
    def test_create_insight_still_runs_when_sample_summary_is_unavailable(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A failing sample lookup yields an insight without sample details and no warning."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add("GET", REPORT_PATH, raw=PDF_BYTES)
        vmray.add_error("GET", SAMPLE_PATH, status_code=500)

        get_sample_report.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert "WARNING" not in action_output.results.output_message
        assert len(siemplify_calls.create_case_insight.calls) == 1
        assert WEBIF_URL not in siemplify_calls.create_case_insight.calls[0][1]["content"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create Insight": "true"},
    )
    def test_insight_failure_is_reported_as_warning_but_action_completes(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """If the platform rejects the insight the action stays COMPLETED with a WARNING suffix."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add("GET", REPORT_PATH, raw=PDF_BYTES)
        siemplify_calls.create_case_insight.side_effect = RuntimeError("insight rejected")

        get_sample_report.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert "WARNING: Insight creation failed. Error: insight rejected" in action_output.results.output_message

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_case_attachment_failure_is_reported_as_warning_but_action_completes(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A failing case-wall attachment keeps the action COMPLETED and adds a WARNING."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add("GET", REPORT_PATH, raw=PDF_BYTES)
        siemplify_calls.add_attachment.side_effect = RuntimeError("attach rejected")

        get_sample_report.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert (
            "WARNING: Failed to attach PDF report to the case. Error: attach rejected"
            in action_output.results.output_message
        )

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_report_download_returns_http_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A 404 on the report endpoint is a 'nothing found' outcome and attaches nothing."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", REPORT_PATH, status_code=404, message="Not found")

        get_sample_report.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == f"No report was found for sample {SAMPLE_ID}."
        assert siemplify_calls.add_attachment.calls == []
        assert siemplify_calls.result_add_attachment.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    @pytest.mark.parametrize("status_code", [401, 500])
    def test_failure_when_report_endpoint_returns_a_real_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
        status_code: int,
    ) -> None:
        """An auth or server error is FAILED with VMRay's reason and attaches nothing."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", REPORT_PATH, status_code=status_code, message="vmray says boom")

        get_sample_report.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"Failed to retrieve the report of sample {SAMPLE_ID}. Error: vmray says boom"
        )
        assert siemplify_calls.add_attachment.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_server_rejects_credentials(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing health check aborts the action with the VMRay error in the message."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        get_sample_report.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"Failed to retrieve the report of sample {SAMPLE_ID}. Error: Invalid API key"
        )


class TestSampleIdValidation:
    """Sample ID ends up in a REST path and a temp file name, so it must be an integer."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": "../../etc/passwd"})
    def test_non_integer_sample_id_fails_before_any_request(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A path-like Sample ID fails the action and no sample request is sent."""
        vmray.add_ok("GET", "/rest/system_info", {})

        get_sample_report.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "valid integer" in action_output.results.output_message
        assert all("/rest/sample/" not in request.request.url.path for request in script_session.request_history)
