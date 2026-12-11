from __future__ import annotations

import json

import pytest
from integration_testing.platform.external_context import ExternalContextRow, MockExternalContext
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState
from TIPCommon.data_models import DatabaseContextType

from elliot_by_vision.actions import elliot_triage
from elliot_by_vision.core.constants import CONTEXT_KEY_FINGERPRINT, CONTEXT_KEY_HISTORY, CONTEXT_KEY_TAGS
from elliot_by_vision.core.snapshot import fingerprint
from elliot_by_vision.tests.common import C2_IP, CONFIG_PATH, HIGH_RISK_DOMAIN, action_context, fixture
from elliot_by_vision.tests.core.cases import ANALYST_EMAIL, vision_case
from elliot_by_vision.tests.core.product import Vision

PARAMS = {
    "Max Entities": "10",
    "Elliot Triage": True,
    "Add Tags": True,
    "Change Priority": True,
    "Force Re-assessment": False,
}
TRUE_POSITIVE = {
    "verdict": "True Positive",
    "confidence": "high",
    "explanation": "The host contacted an Adaptix C2 server operated from Tencent Cloud.",
}


def _case_row(key: str, value: object) -> ExternalContextRow:
    return ExternalContextRow(DatabaseContextType.CASE, "101", key, json.dumps(value))


@pytest.fixture
def known_profiles(vision: Vision) -> Vision:
    vision.ip_profiles[C2_IP] = fixture("ip_c2.json")
    vision.domain_profiles[HIGH_RISK_DOMAIN] = fixture("domain_high_risk.json")
    return vision


@pytest.fixture
def one_case(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(elliot_triage, "read_case", lambda _: vision_case())


class TestElliotTriage:
    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters=PARAMS, input_context=action_context())
    def test_first_assessment(
        self,
        action_output: MockActionOutput,
        known_profiles: Vision,
        one_case: None,
        external_context: MockExternalContext,
    ) -> None:
        known_profiles.triage_response = TRUE_POSITIVE

        elliot_triage.main()

        results = action_output.results
        assert results.execution_state == ExecutionState.COMPLETED
        assert results.result_value == "True Positive"
        result = results.json_output.json_result
        assert result["status"] == "assessed"
        assert result["infrastructure_verdict"] == "High risk"
        assert result["coverage"] == "complete"
        assert result["conflict"] is False
        assert result["priority_raised"] is True
        assert "Vision: True positive (high)" in result["tags"]

        payload = known_profiles.triage_payloads[0]
        assert payload["id"] == "google-secops-case-101"
        assert payload["name"] == "Vision C2 contact from 10.0.0.15"
        assert payload["platform"] == "google_secops"
        assert ANALYST_EMAIL not in json.dumps(payload).lower()

        paths = " ".join(known_profiles.sdk_paths()).lower()
        assert "comments" in paths
        assert "createcaseinsight" in paths
        assert "addtag" in paths
        assert "changepriority" in paths
        stored = external_context.get_row_value(DatabaseContextType.CASE, "101", CONTEXT_KEY_FINGERPRINT)
        assert json.loads(stored)["entities"] == sorted([C2_IP, HIGH_RISK_DOMAIN])

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters=PARAMS,
        input_context=action_context(),
        external_context=MockExternalContext([_case_row(CONTEXT_KEY_FINGERPRINT, fingerprint(vision_case()))]),
    )
    def test_no_material_change_skips_triage(
        self, action_output: MockActionOutput, known_profiles: Vision, one_case: None
    ) -> None:
        known_profiles.triage_response = TRUE_POSITIVE

        elliot_triage.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value == "No Material Change"
        assert known_profiles.triage_payloads == []
        assert not any("comments" in p.lower() for p in known_profiles.sdk_paths())

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={**PARAMS, "Force Re-assessment": True},
        input_context=action_context(),
        external_context=MockExternalContext([
            _case_row(CONTEXT_KEY_FINGERPRINT, fingerprint(vision_case())),
            _case_row(CONTEXT_KEY_TAGS, ["Vision: False positive (low)", "Vision: C2 (Adaptix)"]),
            _case_row(
                CONTEXT_KEY_HISTORY,
                [{"assessed_at": "2026-12-07 10:00", "verdict": "False Positive", "confidence": "low"}],
            ),
        ]),
    )
    def test_forced_reassessment_replaces_the_old_verdict_tag(
        self, action_output: MockActionOutput, known_profiles: Vision, one_case: None
    ) -> None:
        known_profiles.triage_response = TRUE_POSITIVE

        elliot_triage.main()

        assert action_output.results.result_value == "True Positive"
        payload = known_profiles.triage_payloads[0]
        assert payload["previous_assessments"][0]["verdict"] == "False Positive"
        removed = [body for path, body in known_profiles.sdk_calls if "emove" in path and "ag" in path]
        assert "Vision: False positive (low)" in json.dumps(removed)

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters=PARAMS, input_context=action_context())
    def test_elliot_unavailable_still_reports_infrastructure(
        self, action_output: MockActionOutput, known_profiles: Vision, one_case: None
    ) -> None:
        known_profiles.triage_status = 502

        elliot_triage.main()

        results = action_output.results
        assert results.execution_state == ExecutionState.COMPLETED
        assert results.result_value == "Unavailable"
        assert results.json_output.json_result["triage_note"] == "HTTP 502"
        assert results.json_output.json_result["infrastructure_verdict"] == "High risk"

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters=PARAMS, input_context=action_context())
    def test_response_outside_contract_is_not_trusted(
        self, action_output: MockActionOutput, known_profiles: Vision, one_case: None
    ) -> None:
        known_profiles.triage_response = {"verdict": "Malicious", "confidence": "very high", "explanation": "x"}

        elliot_triage.main()

        assert action_output.results.result_value == "Unavailable"

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters=PARAMS, input_context=action_context())
    def test_false_positive_against_c2_evidence_is_a_conflict(
        self, action_output: MockActionOutput, known_profiles: Vision, one_case: None
    ) -> None:
        known_profiles.triage_response = {**TRUE_POSITIVE, "verdict": "False Positive"}

        elliot_triage.main()

        result = action_output.results.json_output.json_result
        assert result["conflict"] is True
        assert "Vision: Conflict: Elliot vs evidence" in result["tags"]

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters=PARAMS, input_context=action_context())
    def test_large_case_is_trimmed_and_says_so(
        self, action_output: MockActionOutput, known_profiles: Vision, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(elliot_triage, "read_case", lambda _: vision_case(events=400))
        known_profiles.triage_response = TRUE_POSITIVE

        elliot_triage.main()

        payload = known_profiles.triage_payloads[0]
        assert payload["truncated"] is True
        assert payload["omitted"]["events"] > 0
        assert len(json.dumps(payload)) <= 60_000
        assert action_output.results.json_output.json_result["omitted"]

    @set_metadata(integration_config_file_path=CONFIG_PATH, parameters=PARAMS, input_context=action_context())
    def test_rejected_key_fails_the_action(
        self, action_output: MockActionOutput, known_profiles: Vision, one_case: None
    ) -> None:
        known_profiles.auth_failure = True

        elliot_triage.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
