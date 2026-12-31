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

"""Tests for the Keycloak Ping action."""

from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import ping
from ..common import CONFIG_PATH

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import KeycloakProduct
    from ..core.session import KeycloakSession


class TestPing:
    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_success(
        self,
        script_session: KeycloakSession,
        action_output: MockActionOutput,
    ) -> None:
        ping.main()

        paths = [record.request.url.path for record in script_session.request_history]
        assert paths == [
            "/realms/master/protocol/openid-connect/token",
            "/admin/realms/corp",
        ]
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert "Successfully connected to the Keycloak server realm 'corp'" in action_output.results.output_message

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_failure_on_auth_error(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
        action_output: MockActionOutput,
    ) -> None:
        keycloak_product.fail_token_status = 401

        ping.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Failed to connect to the Keycloak server!" in action_output.results.output_message

    @set_metadata(
        integration_config={
            "API Root": "https://keycloak.example.com",
            "Realm": "corp",
            "Auth Realm": "master",
            "Client ID": "secops-sa",
            "Client Secret": "test-client-secret",
            "Verify SSL": "False",
        },
    )
    def test_ping_respects_verify_ssl_false(
        self,
        script_session: KeycloakSession,
        action_output: MockActionOutput,
    ) -> None:
        ping.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert script_session.verify is False
