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

import copy
from typing import TYPE_CHECKING

from TIPCommon.base.action import ExecutionState, EntityTypesEnum
from TIPCommon.types import SingleJson

from microsoft_defender_atp.actions import (
    GetMachineVulnerabilities,
)

from microsoft_defender_atp.tests import common
from microsoft_defender_atp.tests.core.product import MicrosoftDefenderATP
from microsoft_defender_atp.tests.core.session import (
    MicrosoftDefenderATPSession,
)
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata

if TYPE_CHECKING:
    import pytest


HOSTNAME_ENTITY: EntityTypesEnum = create_entity(
    identifier=common.MOCK_DATA["machine_data"]["computerDnsName"],
    type_=EntityTypesEnum.HOST_NAME,
)
IP_ENTITY: EntityTypesEnum = create_entity(
    identifier=common.MOCK_DATA["machine_data_ip"]["lastIpAddress"],
    type_=EntityTypesEnum.ADDRESS,
)

DEFAULT_PARAMS: SingleJson = {
    "Severity Filter": "Critical",
    "Threat Filter": "",
    "Sort By": "Severity",
    "Sort Order": "ASC",
    "Max Vulnerabilities To Return": 50,
}

HOSTNAME: str = common.MOCK_DATA["machine_data"]["computerDnsName"]
IP_ADDRESS: str = common.MOCK_DATA["machine_data_ip"]["lastIpAddress"]
SUCCESS_OUTPUT_MESSAGE: str = (
    "Successfully returned vulnerabilities for the following endpoints"
)
NOT_FOUND_ENTITY_IDENTIFIER: str = "not.found.com"
NOT_FOUND_ENTITY: EntityTypesEnum = create_entity(
    identifier=NOT_FOUND_ENTITY_IDENTIFIER, type_=EntityTypesEnum.HOST_NAME
)
NOT_FOUND_OUTPUT_MESSAGE: str = (
    "The action wasn’t able to return vulnerabilities for the "
    "provided endpoints in Microsoft Defender for Endpoint."
)
NO_VULNERABILITIES_FOUND_OUTPUT_MESSAGE: str = (
    "No vulnerabilities were found for the provided endpoints in "
    "Microsoft Defender for Endpoint."
)


@set_metadata(
    integration_config=common.CONFIG,
    parameters=DEFAULT_PARAMS,
    entities=[HOSTNAME_ENTITY, IP_ENTITY],
)
def test_get_machine_vulnerabilities_success(
    microsoft_defender_atp: MicrosoftDefenderATP,
    script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
) -> None:
    """Test for successful execution of the GetMachineVulnerabilities action."""
    machine_data: SingleJson = copy.deepcopy(common.MOCK_DATA["machine_data"])
    machine_data_ip: SingleJson = copy.deepcopy(
        common.MOCK_DATA["machine_data_ip"]
    )
    microsoft_defender_atp.add_machine(machine_data)
    microsoft_defender_atp.add_machine(machine_data_ip)
    microsoft_defender_atp.add_vulnerability(
        copy.deepcopy(common.MOCK_DATA["vulnerability"])
    )

    GetMachineVulnerabilities.main()

    assert len(script_session.request_history) == 5
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (True, "true")
    assert SUCCESS_OUTPUT_MESSAGE in action_output.results.output_message
    assert len(action_output.results.json_output.json_result) == 1


@set_metadata(
    integration_config=common.CONFIG,
    parameters=DEFAULT_PARAMS,
    entities=[NOT_FOUND_ENTITY],
)
def test_get_machine_vulnerabilities_not_found(
    microsoft_defender_atp: MicrosoftDefenderATP,
    script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
) -> None:
    """Test for GetMachineVulnerabilities action when an endpoint is not found."""
    microsoft_defender_atp.cleanup_machines()
    GetMachineVulnerabilities.main()

    assert len(script_session.request_history) == 2
    assert NOT_FOUND_OUTPUT_MESSAGE in action_output.results.output_message
    assert action_output.results.result_value in (False, "false")
    assert action_output.results.execution_state == ExecutionState.COMPLETED


@set_metadata(
    integration_config=common.CONFIG,
    parameters=DEFAULT_PARAMS,
    entities=[HOSTNAME_ENTITY],
)
def test_get_machine_vulnerabilities_no_vulnerabilities_found(
    microsoft_defender_atp: MicrosoftDefenderATP,
    script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
) -> None:
    """Test for GetMachineVulnerabilities action when no vulnerabilities are found."""
    machine_data = copy.deepcopy(common.MOCK_DATA["machine_data"])
    microsoft_defender_atp.add_machine(machine_data)
    microsoft_defender_atp.cleanup_vulnerabilities()
    GetMachineVulnerabilities.main()

    assert len(script_session.request_history) == 3
    action_output = action_output.results.output_message
    assert NO_VULNERABILITIES_FOUND_OUTPUT_MESSAGE in action_output


@set_metadata(
    integration_config=common.GRAPH_CONFIG,
    parameters=DEFAULT_PARAMS,
    entities=[HOSTNAME_ENTITY, IP_ENTITY],
)
def test_get_machine_vulnerabilities_uses_defender_api_with_graph_api_root(
    microsoft_defender_atp: MicrosoftDefenderATP,
    script_session: MicrosoftDefenderATPSession,
    action_output: MockActionOutput,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test that the Defender (V1) manager is used even if Graph API Root is set."""
    clients = common.capture_api_clients(monkeypatch, GetMachineVulnerabilities.GetMachineVulnerabilities)
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data"]))
    microsoft_defender_atp.add_machine(copy.deepcopy(common.MOCK_DATA["machine_data_ip"]))
    microsoft_defender_atp.add_vulnerability(copy.deepcopy(common.MOCK_DATA["vulnerability"]))

    GetMachineVulnerabilities.main()

    assert common.client_names(clients) == [common.DEFENDER_MANAGER_NAME]
    token_scopes = common.token_scopes(script_session)
    assert token_scopes
    assert not any("graph" in scope for scope in token_scopes)
    assert not any("graph" in url for url in common.request_urls(script_session))
    assert len(script_session.request_history) == 5
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value in (True, "true")
    assert SUCCESS_OUTPUT_MESSAGE in action_output.results.output_message
