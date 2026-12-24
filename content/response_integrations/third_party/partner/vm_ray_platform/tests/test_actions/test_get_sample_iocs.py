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

from ...actions import get_sample_iocs
from ..common import CONFIG_PATH
from . import support

if TYPE_CHECKING:
    import types

    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

SAMPLE_ID = "1234"
SAMPLE_PATH = "/rest/sample/1234"
MALICIOUS_PATH = "/rest/sample/1234/iocs/verdict/malicious"
SUSPICIOUS_PATH = "/rest/sample/1234/iocs/verdict/suspicious"
WEBIF_URL = "https://vmray.example.com/user/sample/view?id=1234"
ALL_TYPES = ("domains", "files", "filenames", "ips", "mutexes", "processes", "registry", "urls")
SHA256 = "a" * 64
MD5 = "b" * 32
MALICIOUS_IOCS = {
    "iocs": {
        "domains": [{"domain": "evil.example.com", "verdict": "malicious", "ip_addresses": ["192.0.2.10"]}],
        "files": [
            {
                "filenames": ["dropper.exe"],
                "hashes": [{"sha256_hash": SHA256, "md5_hash": MD5}],
                "verdict": "malicious",
            }
        ],
        "filenames": [],
        "ips": [
            {"ip_address": "192.0.2.10", "verdict": "malicious", "country": "Testland"},
            {"ip_address": "192.0.2.10", "verdict": "malicious"},
        ],
        "mutexes": [{"mutex_name": "Global\\evil", "verdict": "malicious"}],
        "processes": [],
        "registry": [],
        "urls": [{"url": "http://evil.example.com/a", "verdict": "malicious"}],
    }
}
SUSPICIOUS_IOCS = {"iocs": {ioc_type: [] for ioc_type in ALL_TYPES}}
SAMPLE_DATA = [{"sample_id": 1234, "sample_webif_url": WEBIF_URL}]


@pytest.fixture(autouse=True)
def _vmray_test_environment(monkeypatch: pytest.MonkeyPatch, script_session: VMRaySession) -> None:
    """Reset shared VMRayConfig state for every test."""
    support.reset_vmray_config(monkeypatch)


@pytest.fixture
def siemplify_calls(monkeypatch: pytest.MonkeyPatch) -> types.SimpleNamespace:
    """Record the SDK calls that would reach the platform, keeping attachment content."""
    return support.record_siemplify_calls(monkeypatch, read_attachment_files=True)


def _json_result(action_output: MockActionOutput) -> dict:
    """Return the action's JSON result as a dict."""
    result = action_output.results.json_output.json_result
    return json.loads(result) if isinstance(result, str) else result


def _register_default_iocs(vmray: VMRay) -> None:
    """Register system_info plus the malicious and suspicious IOC endpoints."""
    vmray.add_ok("GET", "/rest/system_info", {})
    vmray.add_ok("GET", MALICIOUS_PATH, MALICIOUS_IOCS)
    vmray.add_ok("GET", SUSPICIOUS_PATH, SUSPICIOUS_IOCS)


class TestGetSampleIocs:
    """Tests for the Get Sample IOCs action."""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create IOC Attachment": "false"},
    )
    def test_success_queries_default_verdicts_and_returns_parsed_and_flattened_iocs(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Both default verdicts are queried and the JSON holds parsed IOCs plus deduplicated values."""
        _register_default_iocs(vmray)

        get_sample_iocs.main()

        paths = [item.request.url.path for item in script_session.request_history]
        assert paths == ["/rest/system_info", MALICIOUS_PATH, SUSPICIOUS_PATH]
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == f"Sample IOCs retrieved successfully for {SAMPLE_ID}"
        result = _json_result(action_output)
        assert result["sample_iocs"]["malicious"]["domains"][0]["domain"] == "evil.example.com"
        assert "filenames" not in result["sample_iocs"]["malicious"]
        assert result["sample_iocs"]["suspicious"] == {}
        assert result["ioc_values"]["malicious"] == {
            "ips": ["192.0.2.10"],
            "domains": ["evil.example.com"],
            "urls": ["http://evil.example.com/a"],
            "hashes": [MD5, SHA256],
        }

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={
            "Sample ID": SAMPLE_ID,
            "Selected IOC Verdicts": "malicious",
            "Selected IOC Types": "ips, urls",
            "Create IOC Attachment": "false",
        },
    )
    def test_success_honours_selected_verdicts_and_types(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Only the requested verdict is queried and only the requested IOC types are parsed."""
        _register_default_iocs(vmray)

        get_sample_iocs.main()

        paths = [item.request.url.path for item in script_session.request_history]
        assert MALICIOUS_PATH in paths
        assert SUSPICIOUS_PATH not in paths
        result = _json_result(action_output)
        assert list(result["sample_iocs"]) == ["malicious"]
        assert set(result["sample_iocs"]["malicious"]) == {"ips", "urls"}

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_attachment_enabled_by_default_attaches_csv_and_txt_with_deduplicated_values(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """By default the deduplicated IOC values are attached as a CSV and a TXT file."""
        _register_default_iocs(vmray)

        get_sample_iocs.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        calls = siemplify_calls.add_attachment.calls
        assert [call[0][0].rsplit(".", 1)[1] for call in calls] == ["csv", "txt"]
        # the playbook trigger ignores attachments carrying this prefix, so they are not submitted again
        assert all(call[0][0].rsplit("/", 1)[1].startswith("vmrayplatform_") for call in calls)
        assert calls[0][1]["is_favorite"] is False
        csv_text = siemplify_calls.add_attachment.file_contents[0].decode()
        assert csv_text.splitlines()[0] == "verdict,type,value"
        assert "malicious,ips,192.0.2.10" in csv_text
        assert csv_text.count("192.0.2.10") == 1
        txt_lines = siemplify_calls.add_attachment.file_contents[1].decode().splitlines()
        assert "evil.example.com" in txt_lines
        assert "WARNING" not in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create IOC Attachment": "false"},
    )
    def test_attachment_disabled_attaches_nothing(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """'Create IOC Attachment' off writes no case attachment."""
        _register_default_iocs(vmray)

        get_sample_iocs.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert siemplify_calls.add_attachment.calls == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_attachment_failure_is_reported_as_warning_but_action_completes(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """A failing case attachment keeps the action COMPLETED and lists each failure as a WARNING."""
        _register_default_iocs(vmray)
        siemplify_calls.add_attachment.side_effect = RuntimeError("attach rejected")

        get_sample_iocs.main()

        message = action_output.results.output_message
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert "WARNING: Failed to attach IOC CSV list to the case. Error: attach rejected" in message
        assert "Failed to attach IOC TXT list to the case. Error: attach rejected" in message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create Insight": "true", "Create IOC Attachment": "false"},
    )
    def test_create_insight_writes_ioc_table_with_sample_link(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """'Create Insight' creates one general insight with merged duplicate IOCs and the sample link."""
        _register_default_iocs(vmray)
        vmray.add_ok("GET", SAMPLE_PATH, SAMPLE_DATA)

        get_sample_iocs.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert len(siemplify_calls.create_case_insight.calls) == 1
        kwargs = siemplify_calls.create_case_insight.calls[0][1]
        assert kwargs["title"] == f"VMRay Indicator of Compromise Values for Sample {SAMPLE_ID}"
        assert kwargs["severity"] == 1
        values = support.html_values(kwargs["content"])
        assert "evil.example.com" in values
        assert "192.0.2.10" in values
        assert WEBIF_URL in values
        assert "Download" not in kwargs["content"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create Insight": "true"},
    )
    def test_create_insight_with_attachment_embeds_csv_download_link(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """When the CSV was attached, the insight carries a data-URI download link named after the sample."""
        _register_default_iocs(vmray)
        vmray.add_ok("GET", SAMPLE_PATH, SAMPLE_DATA)

        get_sample_iocs.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        content = siemplify_calls.create_case_insight.calls[0][1]["content"]
        assert f"sample_{SAMPLE_ID}_iocs.csv" in content
        assert "data:text/csv;base64," in content

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create Insight": "true", "Create IOC Attachment": "false"},
    )
    def test_insight_failure_is_reported_as_warning_but_action_completes(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        siemplify_calls: types.SimpleNamespace,
    ) -> None:
        """If the platform rejects the insight the action stays COMPLETED with a WARNING suffix."""
        _register_default_iocs(vmray)
        siemplify_calls.create_case_insight.side_effect = RuntimeError("insight rejected")

        get_sample_iocs.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert "WARNING: Insight creation failed. Error: insight rejected" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create IOC Attachment": "false"},
    )
    def test_success_when_one_verdict_has_no_iocs_uses_remaining_verdict(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A verdict VMRay has nothing for (404) is skipped; the other verdict's IOCs are still returned."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", MALICIOUS_PATH, status_code=404)
        vmray.add_ok("GET", SUSPICIOUS_PATH, MALICIOUS_IOCS)

        get_sample_iocs.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert list(_json_result(action_output)["sample_iocs"]) == ["suspicious"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Sample ID": SAMPLE_ID, "Create IOC Attachment": "false"},
    )
    def test_failure_instead_of_partial_iocs_when_one_verdict_request_errors(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A server error on one verdict must fail the action, not return silently incomplete IOCs."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", MALICIOUS_PATH, status_code=500, message="vmray says boom")
        vmray.add_ok("GET", SUSPICIOUS_PATH, MALICIOUS_IOCS)

        get_sample_iocs.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"Failed to retrieve the IOCs of sample {SAMPLE_ID}. Error: vmray says boom"
        )

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_every_verdict_request_fails(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """When VMRay has no IOCs for any verdict (404), the action completes with a 'nothing found' result."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", MALICIOUS_PATH, status_code=404)
        vmray.add_error("GET", SUSPICIOUS_PATH, status_code=404)

        get_sample_iocs.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == f"No IOCs were found for sample {SAMPLE_ID}."

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_server_rejects_credentials(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A failing health check aborts the action with the VMRay error in the message."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        get_sample_iocs.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"Failed to retrieve the IOCs of sample {SAMPLE_ID}. Error: Invalid API key"
        )

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Sample ID": SAMPLE_ID})
    def test_failure_when_ioc_payload_lacks_a_selected_type(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """An IOC payload missing one of the selected types fails the action with a KeyError message."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", MALICIOUS_PATH, {"iocs": {"ips": []}})
        vmray.add_ok("GET", SUSPICIOUS_PATH, {"iocs": {"ips": []}})

        get_sample_iocs.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith(
            f"Failed to retrieve the IOCs of sample {SAMPLE_ID}. Error:"
        )
