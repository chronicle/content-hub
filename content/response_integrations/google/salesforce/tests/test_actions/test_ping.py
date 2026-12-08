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

from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

import pytest
from soar_sdk.ScriptResult import EXECUTION_STATE_FAILED

from salesforce.actions import Ping

if TYPE_CHECKING:
    from collections.abc import Iterator

CONFIG: dict[str, str] = {
    "Api Root": "https://example.my.salesforce.com",
    "Username": "user",
    "Password": "pass",
    "Token": "token",
    "Verify SSL": "false",
}


@pytest.fixture
def sf_client() -> Iterator[MagicMock]:
    """Mock the Salesforce client used by SalesforceManager."""
    with patch("salesforce.core.SalesforceManager.Salesforce") as salesforce_cls:
        client: MagicMock = salesforce_cls.return_value
        client.query.return_value = {"records": [{"Id": "500A"}], "done": True}
        yield client


def test_ping_executes_lightweight_connectivity_query(sf_client: MagicMock) -> None:
    """Ping validates connectivity with SELECT Id FROM Case LIMIT 1 without paging."""
    with patch.object(Ping, "SiemplifyAction") as action_cls:
        siemplify: MagicMock = action_cls.return_value
        siemplify.get_configuration.return_value = CONFIG
        Ping.main()

    sf_client.query.assert_called_once_with("SELECT Id FROM Case LIMIT 1")
    sf_client.query_more.assert_not_called()
    siemplify.end.assert_called_once_with("Successfully connected.", "true")


def test_ping_handles_connection_failure_cleanly(sf_client: MagicMock) -> None:
    """Ping catches connectivity errors, logs them, and ends with EXECUTION_STATE_FAILED."""
    sf_client.query.side_effect = RuntimeError("INVALID_LOGIN")

    with patch.object(Ping, "SiemplifyAction") as action_cls:
        siemplify: MagicMock = action_cls.return_value
        siemplify.get_configuration.return_value = CONFIG
        Ping.main()

    siemplify.LOGGER.exception.assert_called_once()
    siemplify.end.assert_called_once_with(
        "Failed to connect to the Salesforce server! Error is INVALID_LOGIN",
        "false",
        EXECUTION_STATE_FAILED,
    )


def test_ping_handles_missing_required_config_cleanly(sf_client: MagicMock) -> None:
    """Missing required integration configuration fails cleanly with EXECUTION_STATE_FAILED."""
    incomplete_config = {k: v for k, v in CONFIG.items() if k != "Api Root"}
    with patch.object(Ping, "SiemplifyAction") as action_cls:
        siemplify: MagicMock = action_cls.return_value
        siemplify.get_configuration.return_value = incomplete_config
        Ping.main()

    siemplify.LOGGER.exception.assert_called_once()
    assert siemplify.end.call_args.args[1:] == ("false", EXECUTION_STATE_FAILED)
    assert siemplify.end.call_args.args[0].startswith("Failed to connect to the Salesforce server! Error is ")
    sf_client.query.assert_not_called()


@pytest.mark.parametrize(
    "verify_ssl_override",
    [
        pytest.param(None, id="omitted"),
        pytest.param("", id="empty-string"),
        pytest.param(False, id="native-false"),
    ],
)
def test_ping_defaults_verify_ssl_to_false_when_omitted_or_empty(verify_ssl_override: object) -> None:
    """Omitting Verify SSL or passing an empty/False value succeeds and defaults verify_ssl to False."""
    config: dict[str, object] = {k: v for k, v in CONFIG.items() if k != "Verify SSL"}
    if verify_ssl_override is not None:
        config["Verify SSL"] = verify_ssl_override

    with (
        patch("salesforce.core.SalesforceManager.Salesforce") as salesforce_cls,
        patch.object(Ping, "SiemplifyAction") as action_cls,
    ):
        salesforce_cls.return_value.query.return_value = {"records": [{"Id": "500A"}], "done": True}
        siemplify: MagicMock = action_cls.return_value
        siemplify.get_configuration.return_value = config
        Ping.main()

    assert salesforce_cls.call_args.kwargs["session"].verify is False
    siemplify.end.assert_called_once_with("Successfully connected.", "true")
