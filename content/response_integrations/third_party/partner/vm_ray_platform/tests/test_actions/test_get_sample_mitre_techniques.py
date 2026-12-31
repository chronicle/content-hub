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

from ...actions import get_sample_mitre_techniques
from ..common import CONFIG_PATH

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

MITRE_PATH = r"/rest/sample/5/mitre_attack"

VTI = {
    "category": "Persistence",
    "classifications": ["Trojan"],
    "operation": "Installs system startup script",
    "score": 4,
    "analysis_ids": [77],
    "extra_field": "dropped",
}
TECHNIQUE = {
    "tactics": ["Persistence"],
    "technique": "Registry Run Keys",
    "technique_id": "T1547.001",
    "threat_indicators": [VTI],
}
TECHNIQUE_WITHOUT_VTI = {
    "tactics": ["Discovery"],
    "technique": "System Information Discovery",
    "technique_id": "T1082",
    "threat_indicators": [],
}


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


class TestGetSampleMitreAttackTechniques:
    """Tests for the Get Sample MITRE ATT&CK Techniques action."""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": "5", "Create Insight": "false"},
    )
    def test_get_techniques_success_without_insight(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        insights: list[dict],
    ) -> None:
        """Techniques are parsed into the JSON result and no insight is created."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", MITRE_PATH, {"mitre_attack_techniques": [TECHNIQUE, TECHNIQUE_WITHOUT_VTI]})

        get_sample_mitre_techniques.main()

        assert script_session.request_history[-1].request.url.path == MITRE_PATH
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == "Sample Mitre ATT&CK techniques retrieved successfully for 5"
        techniques = action_output.results.json_output.json_result["sample_techniques"]
        assert techniques[0]["technique_id"] == "T1547.001"
        assert techniques[0]["vtis"] == {
            "Persistence": [
                {
                    "category": "Persistence",
                    "classifications": ["Trojan"],
                    "operation": "Installs system startup script",
                    "score": 4,
                    "analysis_ids": [77],
                }
            ]
        }
        assert "vtis" not in techniques[1]
        assert insights == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": "5", "Create Insight": "true"},
    )
    def test_get_techniques_success_creates_insight(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insights: list[dict],
    ) -> None:
        """With Create Insight enabled one case insight lists the technique and its tactics."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", MITRE_PATH, {"mitre_attack_techniques": [TECHNIQUE]})

        get_sample_mitre_techniques.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert len(insights) == 1
        assert insights[0]["title"] == "MITRE ATT&CK Techniques for Sample 5"
        assert "T1547.001 - Registry Run Keys" in insights[0]["content"]
        assert "<strong>Tactics</strong>: Persistence" in insights[0]["content"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": "5"},
    )
    def test_get_techniques_create_insight_defaults_to_disabled(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insights: list[dict],
    ) -> None:
        """When Create Insight is not supplied no insight is created."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", MITRE_PATH, {"mitre_attack_techniques": [TECHNIQUE]})

        get_sample_mitre_techniques.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert insights == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": "5", "Create Insight": "true"},
    )
    def test_get_techniques_insight_lists_technique_without_vtis(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insights: list[dict],
    ) -> None:
        """A technique with no VTIs is still listed in the insight, with an empty VTI list."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", MITRE_PATH, {"mitre_attack_techniques": [TECHNIQUE_WITHOUT_VTI]})

        get_sample_mitre_techniques.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert len(insights) == 1
        assert "<strong>VTI's</strong>: \n" in insights[0]["content"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": "5", "Create Insight": "false"},
    )
    def test_get_techniques_success_with_empty_technique_list(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A sample without techniques completes with an empty technique list."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", MITRE_PATH, {"mitre_attack_techniques": []})

        get_sample_mitre_techniques.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.json_output.json_result == {"sample_techniques": []}

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": "5", "Create Insight": "false"},
    )
    def test_get_techniques_failure_when_sample_not_found(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 404 from VMRay is a normal 'nothing found' outcome, not a failure."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", MITRE_PATH, status_code=404, message="Sample not found")

        get_sample_mitre_techniques.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "No MITRE ATT&CK techniques were found for sample 5."

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": "5", "Create Insight": "false"},
    )
    @pytest.mark.parametrize("status_code", [401, 500])
    def test_get_techniques_failure_when_vmray_returns_a_real_error(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        status_code: int,
    ) -> None:
        """An auth or server error is FAILED and carries VMRay's reason, not 'no techniques found'."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", MITRE_PATH, status_code=status_code, message="vmray says boom")

        get_sample_mitre_techniques.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            "Failed to retrieve the MITRE ATT&CK techniques of sample 5. Error: vmray says boom"
        )

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": "5", "Create Insight": "false"},
    )
    def test_get_techniques_failure_when_response_is_malformed(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A response without mitre_attack_techniques fails the action and includes the error."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", MITRE_PATH, {})

        get_sample_mitre_techniques.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith(
            "Failed to retrieve the MITRE ATT&CK techniques of sample 5. Error:"
        )

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": "5", "Create Insight": "false"},
    )
    def test_get_techniques_failure_when_healthcheck_fails(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing healthcheck fails the action before the techniques call."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        get_sample_mitre_techniques.main()

        assert all(r.request.url.path != MITRE_PATH for r in script_session.request_history)
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "Invalid API key" in action_output.results.output_message


def test_insight_escapes_html_in_technique_values() -> None:
    """Technique fields come from VMRay data and are HTML-escaped in the insight."""
    content = get_sample_mitre_techniques.prepare_techniques_for_insight([
        {
            "technique_id": "T<1>",
            "technique": "<script>alert(1)</script>",
            "tactics": ["<b>x</b>"],
            "vtis": {"<i>v</i>": {}},
        }
    ])

    assert "<script>" not in content
    assert "&lt;script&gt;" in content
    assert "<b>x</b>" not in content
    assert "<i>v</i>" not in content
