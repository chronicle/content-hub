# Copyright 2026 Google LLC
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

from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from soar_sdk.SiemplifyDataModel import EntityTypes
from soar_sdk.SiemplifyUtils import convert_dict_to_json_result_dict

from rapid7_insight_vm.actions import EnrichAsset
from rapid7_insight_vm.core.Rapid7Manager import Rapid7Manager

CONFIG: dict[str, str] = {
    "Api Root": "https://rapid7.example.com/api/3",
    "Username": "user",
    "Password": "pass",
    "Verify SSL": "false",
}

IP_IDENTIFIER = "10.0.0.1"
HOSTNAME_IDENTIFIER = "HOST-1"

ASSET: dict[str, Any] = {
    "id": 1,
    "ip": "10.0.0.1",
    "hostName": "host-1",
    "mac": "00:00:00:00:00:01",
    "os": "Linux",
    "type": "guest",
    "riskScore": 100.5,
    "vulnerabilities": {"critical": 1, "total": 3},
    "addresses": [{"ip": "10.0.0.1", "mac": "00:00:00:00:00:01"}],
    "software": [{"product": f"package-{index}"} for index in range(50)],
    "services": [{"name": "ssh", "port": 22}],
    "history": [{"type": "SCAN", "version": 1}],
    "users": [{"id": 1, "name": "root"}],
    "userGroups": [{"id": 1, "name": "root"}],
}


def build_entity(identifier: str, entity_type: str) -> MagicMock:
    """Build a mocked target entity."""
    entity = MagicMock()
    entity.identifier = identifier
    entity.entity_type = entity_type
    entity.additional_properties = {}
    entity.is_enriched = False
    return entity


def run_enrich_asset(parameters: dict[str, Any]) -> tuple[MagicMock, list[MagicMock]]:
    """Execute EnrichAsset.main() with a mocked SiemplifyAction and mocked asset search."""
    entities = [
        build_entity(IP_IDENTIFIER, EntityTypes.ADDRESS),
        build_entity(HOSTNAME_IDENTIFIER, EntityTypes.HOSTNAME),
    ]
    with (
        patch.object(EnrichAsset, "SiemplifyAction") as action_cls,
        patch.object(Rapid7Manager, "get_asset_by_ip", return_value=ASSET),
        patch.object(Rapid7Manager, "get_asset_by_hostname", return_value=ASSET),
    ):
        siemplify: MagicMock = action_cls.return_value
        siemplify.get_configuration.return_value = CONFIG
        siemplify.parameters = parameters
        siemplify.target_entities = entities
        EnrichAsset.main()
    return siemplify, entities


def assert_entities_fully_enriched(siemplify: MagicMock, entities: list[MagicMock]) -> None:
    """Assert that everything except the JSON result is built from the full asset."""
    for entity in entities:
        assert entity.is_enriched is True
        assert entity.additional_properties["Rapid7InsightVm_ip_address"] == ASSET["ip"]
        assert entity.additional_properties["Rapid7InsightVm_mac"] == ASSET["mac"]
        assert entity.additional_properties["Rapid7InsightVm_os"] == ASSET["os"]
        assert entity.additional_properties["Rapid7InsightVm_risk_score"] == ASSET["riskScore"]
        assert entity.additional_properties["Rapid7InsightVm_vulnerabilities_total"] == 3

    assert siemplify.result.add_entity_table.call_count == len(entities)
    siemplify.update_entities.assert_called_once_with(entities)
    siemplify.end.assert_called_once_with(
        f"The following entities were enriched by Rapid7 InsightVm:\n{IP_IDENTIFIER}\n{HOSTNAME_IDENTIFIER}",
        "true",
    )


@pytest.mark.parametrize(
    "parameters",
    [
        pytest.param({}, id="omitted"),
        pytest.param({"Fields To Return": None}, id="none"),
        pytest.param({"Fields To Return": ""}, id="empty-string"),
        pytest.param({"Fields To Return": "  "}, id="whitespace"),
        pytest.param({"Fields To Return": " , ,"}, id="only-separators"),
    ],
)
def test_enrich_asset_returns_full_asset_when_fields_to_return_not_set(parameters: dict[str, Any]) -> None:
    """Without Fields To Return the JSON result holds the full asset object for every entity."""
    siemplify, entities = run_enrich_asset(parameters)

    siemplify.result.add_result_json.assert_called_once_with(
        convert_dict_to_json_result_dict({IP_IDENTIFIER: ASSET, HOSTNAME_IDENTIFIER: ASSET})
    )
    assert_entities_fully_enriched(siemplify, entities)


def test_enrich_asset_limits_json_result_to_fields_to_return() -> None:
    """Fields To Return keeps only the listed top-level keys, ignoring case and surrounding spaces."""
    siemplify, entities = run_enrich_asset({"Fields To Return": " IP, hostname ,RISKSCORE,vulnerabilities"})

    expected_asset: dict[str, Any] = {
        "ip": ASSET["ip"],
        "hostName": ASSET["hostName"],
        "riskScore": ASSET["riskScore"],
        "vulnerabilities": ASSET["vulnerabilities"],
    }
    siemplify.result.add_result_json.assert_called_once_with(
        convert_dict_to_json_result_dict({IP_IDENTIFIER: expected_asset, HOSTNAME_IDENTIFIER: expected_asset})
    )
    assert_entities_fully_enriched(siemplify, entities)


def test_enrich_asset_ignores_unknown_fields_to_return() -> None:
    """Fields that do not exist in the asset are ignored and do not fail the action."""
    siemplify, entities = run_enrich_asset({"Fields To Return": "id,doesNotExist"})

    siemplify.result.add_result_json.assert_called_once_with(
        convert_dict_to_json_result_dict({IP_IDENTIFIER: {"id": ASSET["id"]}, HOSTNAME_IDENTIFIER: {"id": ASSET["id"]}})
    )
    assert_entities_fully_enriched(siemplify, entities)
