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

from ...actions import get_sample_vtis
from ..common import CONFIG_PATH
from . import support

if TYPE_CHECKING:
    import types

    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

SAMPLE_ID = "1234"
VTIS_PATH = "/rest/sample/1234/vtis"
SAMPLE_PATH = "/rest/sample/1234"
WEBIF_URL = "https://vmray.example.com/user/sample/view?id=1234"
VTIS_DATA = {
    "threat_indicators": [
        {
            "category": "Network",
            "operation": "Connects to 192.0.2.10",
            "score": 5,
            "classifications": ["C2"],
            "analysis_ids": [1],
            "extra": "dropped",
        },
        {"category": "Persistence", "operation": "Installs autorun", "score": 3, "analysis_ids": [1]},
        {"category": "Network", "operation": "Resolves example.com", "score": 2, "analysis_ids": [1]},
    ]
}
SAMPLE_DATA = [{"sample_id": 1234, "sample_webif_url": WEBIF_URL}]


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


class TestGetSampleVtis:
    """Tests for the Get Sample VTIs action."""

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_success_filters_vtis_below_default_min_score(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """VTIs under the default minimum score (3) are dropped and grouped by category."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", VTIS_PATH, VTIS_DATA)

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert f"Sample VTIs retrieved successfully for {SAMPLE_ID}" == action_output.results.output_message
        assert script_session.request_history[-1].request.url.path == VTIS_PATH
        vtis = _json_result(action_output)["sample_vtis"]
        assert set(vtis) == {"Network", "Persistence"}
        assert vtis["Network"] == [
            {
                "category": "Network",
                "classifications": ["C2"],
                "operation": "Connects to 192.0.2.10",
                "score": 5,
                "analysis_ids": [1],
            }
        ]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Min VTI Score": "5"},
    )
    def test_success_honours_custom_min_vti_score(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A numeric 'Min VTI Score' raises the filter threshold."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", VTIS_PATH, VTIS_DATA)

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert list(_json_result(action_output)["sample_vtis"]) == ["Network"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Min VTI Score": "high"},
    )
    def test_success_ignores_non_numeric_min_vti_score(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A non-numeric 'Min VTI Score' is silently ignored and the default (3) applies."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", VTIS_PATH, VTIS_DATA)

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert set(_json_result(action_output)["sample_vtis"]) == {"Network", "Persistence"}

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Min VTI Score": "5"},
    )
    def test_success_with_no_vti_above_threshold_returns_empty_result(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """When every VTI is filtered out the action still succeeds with an empty result."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", VTIS_PATH, {"threat_indicators": [{"category": "Network", "score": 1}]})

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert _json_result(action_output) == {"sample_vtis": {}}

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_no_insight_created_by_default(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """Without 'Create Insight' no case insight is written and the sample is not fetched."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", VTIS_PATH, VTIS_DATA)

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert siemplify_calls.create_case_insight.calls == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create Insight": "true"},
    )
    def test_create_insight_writes_vti_table_with_sample_link(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """'Create Insight' creates one general insight listing the VTIs and the sample link."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", VTIS_PATH, VTIS_DATA)
        vmray.add_ok("GET", SAMPLE_PATH, SAMPLE_DATA)

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.output_message == f"Sample VTIs retrieved successfully for {SAMPLE_ID}"
        assert len(siemplify_calls.create_case_insight.calls) == 1
        kwargs = siemplify_calls.create_case_insight.calls[0][1]
        assert kwargs["title"] == f"VMRay Threat Identifiers for Sample {SAMPLE_ID}"
        assert kwargs["severity"] == 1
        assert "Connects to 192.0.2.10" in kwargs["content"]
        assert "Resolves example.com" not in kwargs["content"]
        assert WEBIF_URL in support.html_values(kwargs["content"])
        assert script_session.request_history[-1].request.url.path == SAMPLE_PATH

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create Insight": "true"},
    )
    def test_create_insight_still_runs_when_sample_lookup_fails(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A failing sample lookup only drops the VMRay link; the insight is still created."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", VTIS_PATH, VTIS_DATA)
        vmray.add_error("GET", SAMPLE_PATH, status_code=500)

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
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
        vmray.add_ok("GET", VTIS_PATH, VTIS_DATA)
        siemplify_calls.create_case_insight.side_effect = RuntimeError("insight rejected")

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert "WARNING: Insight creation failed. Error: insight rejected" in action_output.results.output_message

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_vmray_returns_http_error_for_vtis(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 404 on the VTI endpoint is a normal 'nothing found' outcome, not a failure."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", VTIS_PATH, status_code=404, message="Not found")

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == f"No VTIs were found for sample {SAMPLE_ID}."

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    @pytest.mark.parametrize("status_code", [401, 500])
    def test_failure_when_vtis_endpoint_returns_a_real_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        status_code: int,
    ) -> None:
        """An auth or server error is FAILED and carries VMRay's reason, not 'no VTIs found'."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", VTIS_PATH, status_code=status_code, message="vmray says boom")

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"Failed to retrieve the VTIs of sample {SAMPLE_ID}. Error: vmray says boom"
        )

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_server_rejects_credentials(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing health check aborts the action with the VMRay error in the message."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"Failed to retrieve the VTIs of sample {SAMPLE_ID}. Error: Invalid API key"
        )

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_vti_payload_is_malformed(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A VTI payload without 'threat_indicators' fails the action with the parsing error."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", VTIS_PATH, {"unexpected": []})

        get_sample_vtis.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "threat_indicators" in action_output.results.output_message
