from __future__ import annotations

from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import EntityTypesEnum, ExecutionState

from elliot_by_vision.actions import enrich_domain
from elliot_by_vision.tests.common import CONFIG_PATH, HIGH_RISK_DOMAIN, action_context, fixture
from elliot_by_vision.tests.core.product import Vision

PARAMS = {"Create Insight": True}


class TestEnrichDomain:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters=PARAMS,
        input_context=action_context(),
        entities=[create_entity(HIGH_RISK_DOMAIN.upper(), EntityTypesEnum.DOMAIN)],
    )
    def test_high_risk_domain_is_enriched(self, action_output: MockActionOutput, vision: Vision) -> None:
        vision.domain_profiles[HIGH_RISK_DOMAIN] = fixture("domain_high_risk.json")

        enrich_domain.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        result = {r["Entity"]: r["EntityResult"] for r in action_output.results.json_output.json_result}
        assert result[HIGH_RISK_DOMAIN.upper()]["class"] == "High-risk domain"

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters=PARAMS,
        input_context=action_context(),
        entities=[create_entity(f"https://{HIGH_RISK_DOMAIN}/login", EntityTypesEnum.URL)],
    )
    def test_url_entity_uses_its_host(self, action_output: MockActionOutput, vision: Vision) -> None:
        vision.domain_profiles[HIGH_RISK_DOMAIN] = fixture("domain_high_risk.json")

        enrich_domain.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters=PARAMS,
        input_context=action_context(),
        entities=[create_entity("unknown.example", EntityTypesEnum.DOMAIN)],
    )
    def test_unknown_domain(self, action_output: MockActionOutput) -> None:
        enrich_domain.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
