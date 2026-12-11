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

"""Black-box tests for mail flow rule actions consuming ``EMAIL_REGEX`` and ``DOMAIN_REGEX``."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING

from soar_sdk.ScriptResult import (
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_FAILED,
)
from soar_sdk.SiemplifyDataModel import EntityTypes

from exchange_extension_pack.actions import (
    AddDomainsToExchangeSiemplifyMailFlowRules,
    AddSendersToExchangeSiemplifyMailFlowRule,
    RemoveDomainsFromExchangeSiemplifyMailFlowRules,
    RemoveSendersFromExchangeSiemplifyMailFlowRules,
)
from exchange_extension_pack.core.constants import COMPLETED_STATUS, RULES
from exchange_extension_pack.tests.conftest import (
    ActionJsonResults,
    ActionOutput,
    MockPowerShellBoundary,
    MockSiemplifyEntity,
    ParamValue,
)

if TYPE_CHECKING:
    from unittest.mock import MagicMock

_DOMAINS_RULE = RULES["domains_permanently_delete"]
_SENDERS_RULE = RULES["senders_permanently_delete"]
_REDOS_DOMAIN_PAYLOAD = "-." * 500 + "!"
_REDOS_EMAIL_PAYLOAD = "+@" + "-." * 500 + "!"
_MAX_ACTION_LATENCY_SECONDS = 0.05


def test_add_domains_handles_mixed_valid_invalid_and_redos_payload(
    mock_siemplify: MagicMock,
    powershell_boundary: MockPowerShellBoundary,
    action_params: dict[str, ParamValue],
    action_output: ActionOutput,
    action_json_results: ActionJsonResults,
) -> None:
    """Verifies AddDomains filters invalid/ReDoS inputs and adds valid domains cleanly."""
    del mock_siemplify
    action_params.update({
        "Domains": f"example.com, invalid..domain, {_REDOS_DOMAIN_PAYLOAD}",
        "Rule to add Domains to": _DOMAINS_RULE,
        "additional_data": json.dumps({"get_rules": COMPLETED_STATUS}),
    })

    start = time.perf_counter()
    AddDomainsToExchangeSiemplifyMailFlowRules.main()
    elapsed = time.perf_counter() - start

    assert elapsed < _MAX_ACTION_LATENCY_SECONDS
    assert action_output.status == EXECUTION_STATE_COMPLETED
    assert action_output.result_value is True
    assert isinstance(action_json_results.payload, dict)
    assert action_json_results.payload["success"] == ["example.com"]
    assert set(action_json_results.payload["invalid"]) == {
        "invalid..domain",
        _REDOS_DOMAIN_PAYLOAD,
    }
    assert any("New-TransportRule" in cmd for cmd in powershell_boundary.executed_commands)


def test_add_domains_rejects_redos_only_input_without_calling_powershell(
    mock_siemplify: MagicMock,
    powershell_boundary: MockPowerShellBoundary,
    action_params: dict[str, ParamValue],
    action_output: ActionOutput,
) -> None:
    """Verifies AddDomains rejects a ReDoS-only domain parameter in linear time."""
    del mock_siemplify
    action_params.update({
        "Domains": _REDOS_DOMAIN_PAYLOAD,
        "Rule to add Domains to": _DOMAINS_RULE,
    })

    start = time.perf_counter()
    AddDomainsToExchangeSiemplifyMailFlowRules.main()
    elapsed = time.perf_counter() - start

    assert elapsed < _MAX_ACTION_LATENCY_SECONDS
    assert action_output.status == EXECUTION_STATE_FAILED
    assert action_output.result_value is False
    assert 'No valid domains provided in "Domains" parameter' in (action_output.output_message or "")
    assert powershell_boundary.executed_commands == []


def test_remove_domains_filters_redos_and_removes_valid_domain(
    mock_siemplify: MagicMock,
    powershell_boundary: MockPowerShellBoundary,
    action_params: dict[str, ParamValue],
    action_output: ActionOutput,
    action_json_results: ActionJsonResults,
) -> None:
    """Verifies RemoveDomains filters invalid/ReDoS inputs and removes valid domains."""
    del mock_siemplify
    action_params.update({
        "Domains": f"remove.example.com, {_REDOS_DOMAIN_PAYLOAD}",
        "Rule to remove Domains from": _DOMAINS_RULE,
        "additional_data": json.dumps({
            "get_rules": COMPLETED_STATUS,
            _DOMAINS_RULE: ["keep.example.com", "remove.example.com"],
        }),
    })

    start = time.perf_counter()
    RemoveDomainsFromExchangeSiemplifyMailFlowRules.main()
    elapsed = time.perf_counter() - start

    assert elapsed < _MAX_ACTION_LATENCY_SECONDS
    assert action_output.status == EXECUTION_STATE_COMPLETED
    assert action_output.result_value is True
    assert isinstance(action_json_results.payload, dict)
    assert action_json_results.payload["success"] == ["remove.example.com"]
    assert action_json_results.payload["invalid"] == [_REDOS_DOMAIN_PAYLOAD]
    assert any("Set-TransportRule" in cmd for cmd in powershell_boundary.executed_commands)


def test_remove_domains_rejects_redos_only_input(
    mock_siemplify: MagicMock,
    powershell_boundary: MockPowerShellBoundary,
    action_params: dict[str, ParamValue],
    action_output: ActionOutput,
) -> None:
    """Verifies RemoveDomains rejects a ReDoS-only domain parameter without mutating rules."""
    del mock_siemplify
    action_params.update({
        "Domains": _REDOS_DOMAIN_PAYLOAD,
        "Rule to remove Domains from": _DOMAINS_RULE,
    })

    start = time.perf_counter()
    RemoveDomainsFromExchangeSiemplifyMailFlowRules.main()
    elapsed = time.perf_counter() - start

    assert elapsed < _MAX_ACTION_LATENCY_SECONDS
    assert action_output.status == EXECUTION_STATE_FAILED
    assert action_output.result_value is False
    assert powershell_boundary.executed_commands == []


def test_add_senders_handles_mixed_valid_invalid_and_redos_param(
    mock_siemplify: MagicMock,
    powershell_boundary: MockPowerShellBoundary,
    action_params: dict[str, ParamValue],
    action_output: ActionOutput,
    action_json_results: ActionJsonResults,
) -> None:
    """Verifies AddSenders filters malformed/ReDoS emails and adds valid senders."""
    del mock_siemplify
    action_params.update({
        "Email Addresses": f"sender@example.com, bad@example..com, {_REDOS_EMAIL_PAYLOAD}",
        "Rule to add senders to": _SENDERS_RULE,
        "Should add senders' domain to the corresponding Domains List rule as well?": False,
        "additional_data": json.dumps({"get_rules": COMPLETED_STATUS}),
    })

    start = time.perf_counter()
    AddSendersToExchangeSiemplifyMailFlowRule.main()
    elapsed = time.perf_counter() - start

    assert elapsed < _MAX_ACTION_LATENCY_SECONDS
    assert action_output.status == EXECUTION_STATE_COMPLETED
    assert action_output.result_value is True
    assert isinstance(action_json_results.payload, dict)
    assert action_json_results.payload["success"] == ["sender@example.com"]
    assert set(action_json_results.payload["invalid"]) == {
        "bad@example..com",
        _REDOS_EMAIL_PAYLOAD,
    }
    assert any("New-TransportRule" in cmd for cmd in powershell_boundary.executed_commands)


def test_add_senders_rejects_redos_user_entity_quickly(
    mock_siemplify: MagicMock,
    powershell_boundary: MockPowerShellBoundary,
    action_params: dict[str, ParamValue],
    action_output: ActionOutput,
) -> None:
    """Verifies AddSenders rejects a ReDoS payload supplied via User entity in linear time."""
    mock_siemplify.target_entities = [
        MockSiemplifyEntity(
            identifier=_REDOS_EMAIL_PAYLOAD,
            entity_type=EntityTypes.USER,
        )
    ]
    action_params.update({
        "Email Addresses": "",
        "Rule to add senders to": _SENDERS_RULE,
        "Should add senders' domain to the corresponding Domains List rule as well?": False,
    })

    start = time.perf_counter()
    AddSendersToExchangeSiemplifyMailFlowRule.main()
    elapsed = time.perf_counter() - start

    assert elapsed < _MAX_ACTION_LATENCY_SECONDS
    assert action_output.status == EXECUTION_STATE_FAILED
    assert action_output.result_value is False
    assert 'No valid email addresses provided in "Email Addresses" parameter' in (action_output.output_message or "")
    assert powershell_boundary.executed_commands == []


def test_remove_senders_filters_redos_and_removes_valid_sender(
    mock_siemplify: MagicMock,
    powershell_boundary: MockPowerShellBoundary,
    action_params: dict[str, ParamValue],
    action_output: ActionOutput,
    action_json_results: ActionJsonResults,
) -> None:
    """Verifies RemoveSenders filters invalid/ReDoS inputs and removes valid senders."""
    del mock_siemplify
    action_params.update({
        "Email Addresses": f"remove@example.com, {_REDOS_EMAIL_PAYLOAD}",
        "Rule to remove Senders from": _SENDERS_RULE,
        "Should remove senders' domains from the corresponding Domains List rule as well?": False,
        "additional_data": json.dumps({
            "get_rules": COMPLETED_STATUS,
            "existing_rules": [_SENDERS_RULE],
            _SENDERS_RULE: ["keep@example.com", "remove@example.com"],
        }),
    })

    start = time.perf_counter()
    RemoveSendersFromExchangeSiemplifyMailFlowRules.main()
    elapsed = time.perf_counter() - start

    assert elapsed < _MAX_ACTION_LATENCY_SECONDS
    assert action_output.status == EXECUTION_STATE_COMPLETED
    assert action_output.result_value is True
    assert isinstance(action_json_results.payload, dict)
    assert action_json_results.payload["success"] == ["remove@example.com"]
    assert action_json_results.payload["invalid"] == [_REDOS_EMAIL_PAYLOAD]
    assert any("Set-TransportRule" in cmd for cmd in powershell_boundary.executed_commands)


def test_remove_senders_rejects_redos_user_entity_quickly(
    mock_siemplify: MagicMock,
    powershell_boundary: MockPowerShellBoundary,
    action_params: dict[str, ParamValue],
    action_output: ActionOutput,
) -> None:
    """Verifies RemoveSenders rejects a ReDoS payload supplied via User entity."""
    mock_siemplify.target_entities = [
        MockSiemplifyEntity(
            identifier=_REDOS_EMAIL_PAYLOAD,
            entity_type=EntityTypes.USER,
        )
    ]
    action_params.update({
        "Email Addresses": "",
        "Rule to remove Senders from": _SENDERS_RULE,
        "Should remove senders' domains from the corresponding Domains List rule as well?": False,
    })

    start = time.perf_counter()
    RemoveSendersFromExchangeSiemplifyMailFlowRules.main()
    elapsed = time.perf_counter() - start

    assert elapsed < _MAX_ACTION_LATENCY_SECONDS
    assert action_output.status == EXECUTION_STATE_FAILED
    assert action_output.result_value is False
    assert powershell_boundary.executed_commands == []
