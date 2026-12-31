from __future__ import annotations

from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import EntityTypesEnum, ExecutionState

from elliot_by_vision.actions import enrich_ip
from elliot_by_vision.tests.common import C2_IP, CONFIG_PATH, RESOLVER_IP, action_context, fixture
from elliot_by_vision.tests.core.product import Vision
from elliot_by_vision.tests.core.session import VisionSession

PARAMS = {"Create Insight": True}


class TestEnrichIp:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters=PARAMS,
        input_context=action_context(),
        entities=[create_entity(C2_IP, EntityTypesEnum.ADDRESS)],
    )
    def test_c2_address_is_enriched(self, action_output: MockActionOutput, vision: Vision) -> None:
        vision.ip_profiles[C2_IP] = fixture("ip_c2.json")

        enrich_ip.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        result = {r["Entity"]: r["EntityResult"] for r in action_output.results.json_output.json_result}
        assert result[C2_IP]["risk"] == "HIGH"
        assert result[C2_IP]["c2_family"] == "Adaptix"
        assert any("/sdk/UpdateEntities" in p or "update" in p.lower() for p in vision.sdk_paths())

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters=PARAMS,
        input_context=action_context(),
        entities=[create_entity("10.1.2.3", EntityTypesEnum.ADDRESS)],
    )
    def test_private_address_is_not_sent(self, action_output: MockActionOutput, script_session: VisionSession) -> None:
        enrich_ip.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert not [r for r in script_session.request_history if "/ip/" in r.request.url.path]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters=PARAMS,
        input_context=action_context(),
        entities=[create_entity(RESOLVER_IP, EntityTypesEnum.ADDRESS)],
    )
    def test_unknown_address_is_reported_not_found(self, action_output: MockActionOutput) -> None:
        enrich_ip.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert RESOLVER_IP in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters=PARAMS,
        input_context=action_context(),
        entities=[create_entity(C2_IP, EntityTypesEnum.ADDRESS)],
    )
    def test_rejected_key_fails_the_action(self, action_output: MockActionOutput, vision: Vision) -> None:
        vision.auth_failure = True

        enrich_ip.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
