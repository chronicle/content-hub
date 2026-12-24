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
from typing import TYPE_CHECKING, Any

import pytest
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import submit_hash
from ..common import CONFIG_PATH

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

MD5 = "d41d8cd98f00b204e9800998ecf8427e"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
OTHER_MD5 = "0123456789abcdef0123456789abcdef"
WEBIF_URL = "https://vmray.example.com/user/sample/view?id=42"

SAMPLE: dict[str, Any] = {
    "sample_id": 42,
    "sample_verdict": "malicious",
    "sample_vti_score": 100,
    "sample_severity": "malicious",
    "sample_md5hash": MD5,
    "sample_sha1hash": SHA1,
    "sample_sha256hash": SHA256,
    "sample_webif_url": WEBIF_URL,
    "sample_classifications": ["Trojan", "Dropper"],
    "sample_threat_names": ["Evil.A"],
    "sample_type": "Windows Exe",
    "sample_filename": "evil.exe",
}


class _Entity:
    """Minimal stand-in for a SOAR entity."""

    def __init__(self, identifier: str, entity_type: str = "FILEHASH") -> None:
        """Create an entity with the attributes the action reads and writes."""
        self.identifier = identifier
        self.entity_type = entity_type
        self.additional_properties: dict[str, Any] = {}
        self.is_enriched = False
        self.is_suspicious = False


class _Recorder:
    """Records the keyword arguments of every call."""

    def __init__(self, error: Exception | None = None) -> None:
        """Create a recorder, optionally raising ``error`` on each call."""
        self.calls: list[dict[str, Any]] = []
        self.args: list[Any] = []
        self.error = error

    def __call__(self, *args: Any, **kwargs: Any) -> None:
        """Record a call ."""
        self.args.append(args)
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error


@pytest.fixture
def insight(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    """Record ``create_case_insight`` calls instead of hitting the SOAR platform."""
    recorder = _Recorder()
    # Patch both SDK copies: the TIPCommon Action base class uses the flat ``SiemplifyAction``.
    for module_prefix in ("soar_sdk.", ""):
        monkeypatch.setattr(f"{module_prefix}SiemplifyAction.SiemplifyAction.create_case_insight", recorder)
    return recorder


@pytest.fixture
def update_entities(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    """Record ``update_entities`` calls instead of hitting the SOAR platform."""
    recorder = _Recorder()
    # Patch both SDK copies: the TIPCommon Action base class uses the flat ``SiemplifyAction``.
    for module_prefix in ("soar_sdk.", ""):
        monkeypatch.setattr(f"{module_prefix}SiemplifyAction.SiemplifyAction.update_entities", recorder)
    return recorder


def _json_result(action_output: MockActionOutput) -> Any:
    """Return the parsed JSON result of the action."""
    raw = action_output.results.json_output.json_result
    return json.loads(raw) if isinstance(raw, str) else raw


class TestSubmitHash:
    """Tests for the Submit Hash action."""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Hash": MD5},
    )
    def test_hash_parameter_found_completes_with_json_and_insight(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        insight: _Recorder,
    ) -> None:
        """A known hash from the parameter completes, returns JSON and creates one insight."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/sample/md5/{MD5}", [SAMPLE])

        submit_hash.main()

        paths = [item.request.url.path for item in script_session.request_history]
        assert paths == ["/rest/system_info", f"/rest/sample/md5/{MD5}"]
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == (
            f"Successfully retrieved VMRay sample information for the following entities: {MD5}"
        )
        result = _json_result(action_output)
        assert result[0]["Entity"] == MD5
        assert result[0]["EntityResult"]["sample"]["sample_id"] == 42
        assert result[0]["EntityResult"]["sample"]["sample_verdict"] == "malicious"
        assert len(insight.calls) == 1
        assert insight.calls[0]["title"] == f"VMRay Hash Lookup - {MD5}"
        assert insight.calls[0]["entity_identifier"] == ""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Hash": f" {MD5.upper()} , {SHA1} ,{SHA256}"},
    )
    def test_hash_parameter_is_trimmed_lowercased_and_routed_by_length(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Each hash is trimmed, lowercased and sent to the endpoint of its length-derived type."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", r"/rest/sample/(md5|sha1|sha256)/[0-9a-f]+", [SAMPLE])

        submit_hash.main()

        paths = [item.request.url.path for item in script_session.request_history[1:]]
        assert paths == [
            f"/rest/sample/md5/{MD5}",
            f"/rest/sample/sha1/{SHA1}",
            f"/rest/sample/sha256/{SHA256}",
        ]
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert len(_json_result(action_output)) == 3

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Hash": MD5, "Create Insight": "false"},
    )
    def test_create_insight_false_skips_insight(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insight: _Recorder,
    ) -> None:
        """Create Insight = false still completes but creates no case insight."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/sample/md5/{MD5}", [SAMPLE])

        submit_hash.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert insight.calls == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Hash": MD5},
    )
    def test_insight_creation_failure_adds_warning_but_still_succeeds(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A failing create_case_insight only appends a WARNING line to the message."""
        recorder = _Recorder(error=RuntimeError("insight boom"))
        # Patch both SDK copies: the TIPCommon Action base class uses the flat ``SiemplifyAction``.
        for module_prefix in ("soar_sdk.", ""):
            monkeypatch.setattr(f"{module_prefix}SiemplifyAction.SiemplifyAction.create_case_insight", recorder)
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/sample/md5/{MD5}", [SAMPLE])

        submit_hash.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert f"WARNING: Failed to create the case insight for: {MD5} (error: insight boom)" in (
            action_output.results.output_message
        )

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        entities=[_Entity(SHA256)],
    )
    def test_filehash_entity_is_enriched_and_updated(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insight: _Recorder,
        update_entities: _Recorder,
    ) -> None:
        """A FILEHASH entity gets VMRay_* properties, is flagged suspicious and updated."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/sample/sha256/{SHA256}", [SAMPLE])

        submit_hash.main()

        entity = update_entities.args[0][0][0]
        assert entity.identifier == SHA256
        assert entity.is_enriched is True
        assert entity.is_suspicious is True
        assert entity.additional_properties["VMRay_sample_verdict"] == "malicious"
        assert entity.additional_properties["VMRay_sample_classifications"] == "Trojan, Dropper"
        assert entity.additional_properties["VMRay_sample_id"] == 42
        assert insight.calls[0]["entity_identifier"] == SHA256
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        entities=[_Entity(SHA256)],
    )
    def test_clean_verdict_entity_is_not_marked_suspicious(
        self,
        vmray: VMRay,
        update_entities: _Recorder,
    ) -> None:
        """A clean sample enriches the entity but does not mark it suspicious."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/sample/sha256/{SHA256}", [{**SAMPLE, "sample_verdict": "clean"}])

        submit_hash.main()

        entity = update_entities.args[0][0][0]
        assert entity.is_enriched is True
        assert entity.is_suspicious is False

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Hash": OTHER_MD5},
        entities=[_Entity(SHA256)],
    )
    def test_hash_parameter_takes_precedence_over_entities(
        self,
        script_session: VMRaySession,
        vmray: VMRay,
        update_entities: _Recorder,
    ) -> None:
        """When the Hash parameter is set, FILEHASH entities in scope are ignored."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/sample/md5/{OTHER_MD5}", [SAMPLE])

        submit_hash.main()

        paths = [item.request.url.path for item in script_session.request_history]
        assert f"/rest/sample/md5/{OTHER_MD5}" in paths
        assert not any(SHA256 in path for path in paths)
        assert update_entities.calls == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Hash": MD5},
    )
    def test_hash_not_found_completes_with_false(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """An empty VMRay answer is reported as not found; the action still completes."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/sample/md5/{MD5}", [])

        submit_hash.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == f"The following entities were not found in VMRay: {MD5}"
        assert _json_result(action_output) == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Hash": "not-a-hash, abc123"},
    )
    def test_invalid_hash_values_are_skipped(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Values that are not 32/40/64 hex characters are skipped without any lookup."""
        vmray.add_ok("GET", "/rest/system_info", {})

        submit_hash.main()

        assert [item.request.url.path for item in script_session.request_history] == ["/rest/system_info"]
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            "The following entities were skipped: not-a-hash (unsupported hash type), abc123 (unsupported hash type)"
        )

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Hash": f"{MD5}, {SHA1}, junk"},
    )
    def test_mixed_inputs_report_each_outcome_and_keep_going(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """One found, one failing and one invalid hash each appear in the message."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/sample/md5/{MD5}", [SAMPLE])
        vmray.add_error("GET", f"/rest/sample/sha1/{SHA1}", status_code=500, message="kaboom")

        submit_hash.main()

        message = action_output.results.output_message
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert f"for the following entities: {MD5}" in message
        assert "The following entities were skipped: junk (unsupported hash type)" in message
        assert f"The following entities failed: {SHA1} (error:" in message
        assert "kaboom" in message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Hash": MD5},
    )
    def test_sample_lookup_http_error_is_reported_as_failed_entity(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A VMRay HTTP error on the lookup is recorded per hash; the action itself completes."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", f"/rest/sample/md5/{MD5}", status_code=500, message="server down")

        submit_hash.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith(f"The following entities failed: {MD5} (error:")
        assert "server down" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Hash": MD5},
    )
    def test_healthcheck_failure_fails_the_action(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """If the VMRay server rejects the healthcheck the action fails with the common error."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        submit_hash.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith('Error executing action "VMRay - Submit Hash". Reason:')
        assert "Invalid API key" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        entities=[_Entity("https://example.com", "DestinationURL")],
    )
    def test_no_filehash_entities_and_no_parameter_completes_with_false(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """With no hash parameter and only non-FILEHASH entities, nothing is sent to VMRay."""
        submit_hash.main()

        assert script_session.request_history == []
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            "No FILEHASH entities found in scope. "
            "Please run the action on FILEHASH entities or provide a value in 'HASH'."
        )
        assert _json_result(action_output) == []
