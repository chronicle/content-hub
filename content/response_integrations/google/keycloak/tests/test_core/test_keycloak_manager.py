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

"""Unit tests for KeycloakManager and core utility helpers."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
import requests

from ...core.exceptions import (
    KeycloakAmbiguousUserError,
    KeycloakAuthError,
    KeycloakManagerError,
    KeycloakNotFoundError,
    KeycloakValidationError,
)
from ...core.keycloak_manager import (
    ExecuteActionsEmailOptions,
    KeycloakConfig,
    KeycloakManager,
    UserEventsQuery,
)
from ...core.utils import (
    build_user_enrichment,
    normalize_role_mappings,
    normalize_session,
    parse_csv,
    parse_result_limit,
    resolve_time_range,
)
from ..common import CONFIG

if TYPE_CHECKING:
    from ..core.product import KeycloakProduct
    from ..core.session import KeycloakSession


class _RecordingLogger:
    def __init__(self) -> None:
        self.debug_messages: list[str] = []
        self.info_messages: list[str] = []
        self.warn_messages: list[str] = []
        self.error_messages: list[str] = []

    def debug(self, message: str) -> None:
        self.debug_messages.append(message)

    def info(self, message: str) -> None:
        self.info_messages.append(message)

    def warn(self, message: str) -> None:
        self.warn_messages.append(message)

    def error(self, message: str) -> None:
        self.error_messages.append(message)


def _make_manager(
    session: KeycloakSession,
    *,
    api_root: str = "https://keycloak.example.com/",
    client_secret: str | None = None,
    logger: _RecordingLogger | None = None,
) -> KeycloakManager:
    config = KeycloakConfig(
        api_root=api_root,
        default_realm="corp",
        auth_realm="master",
        client_id="secops-sa",
        client_secret=str(CONFIG["Client Secret"]) if client_secret is None else client_secret,
    )
    return KeycloakManager(config, logger=logger, session=session)


class TestKeycloakManager:
    def test_invalid_api_root_raises_validation_error(self, script_session: KeycloakSession) -> None:
        with pytest.raises(KeycloakValidationError, match="API Root"):
            _make_manager(script_session, api_root="ftp://keycloak.example.com")

    def test_token_caching_and_auth_realm_endpoint(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        manager = _make_manager(script_session)

        manager.test_connectivity()
        manager.get_realms()

        assert keycloak_product.token_counter == 1
        token_requests = [r for r in script_session.request_history if r.request.url.path.endswith("/token")]
        assert len(token_requests) == 1
        assert token_requests[0].request.url.path == "/realms/master/protocol/openid-connect/token"

    def test_single_401_retry_refreshes_token(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        keycloak_product.expire_first_api_call = True
        logger = _RecordingLogger()
        manager = _make_manager(script_session, logger=logger)

        realm = manager.test_connectivity()

        assert realm["realm"] == "corp"
        assert keycloak_product.token_counter == 2
        assert any("HTTP 401" in msg and "refreshing access token" in msg for msg in logger.info_messages)
        assert all("mock-token" not in msg for msg in logger.info_messages)

    def test_invalid_expires_in_logs_warning_and_uses_default_ttl(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        keycloak_product.token_expires_in = None
        logger = _RecordingLogger()
        manager = _make_manager(script_session, logger=logger)

        realm = manager.test_connectivity()

        assert realm["realm"] == "corp"
        assert any("expires_in" in msg for msg in logger.warn_messages)

    def test_non_dict_token_response_raises_auth_error(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        keycloak_product.issue_token = lambda: (200, ["unexpected-list"])  # type: ignore[method-assign]
        manager = _make_manager(script_session)

        with pytest.raises(KeycloakAuthError, match="not a JSON object"):
            manager.test_connectivity()

    def test_secret_is_redacted_on_token_error(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        secret = "ultra-sensitive-client-secret-123"  # ruff:ignore[hardcoded-password-string]
        keycloak_product.fail_token_status = 401
        keycloak_product.fail_token_body = {"error_description": f"Bad secret {secret}"}
        manager = _make_manager(script_session, client_secret=secret)

        with pytest.raises(KeycloakAuthError) as exc_info:
            manager.test_connectivity()

        assert secret not in str(exc_info.value)
        assert "[REDACTED]" in str(exc_info.value)

    def test_forbidden_403_raises_auth_error(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        keycloak_product.fail_api_status = 403
        manager = _make_manager(script_session)

        with pytest.raises(KeycloakAuthError, match="HTTP 403"):
            manager.get_realms()

    def test_network_error_redacts_secret(self, script_session: KeycloakSession) -> None:
        secret = "leak-me-not-secret"  # ruff:ignore[hardcoded-password-string]

        def broken_post(*args: object, **kwargs: object) -> None:
            msg = f"Connection error with {secret}"
            raise requests.ConnectionError(msg)

        script_session.post = broken_post  # type: ignore[method-assign]
        manager = _make_manager(script_session, client_secret=secret)

        with pytest.raises(KeycloakAuthError) as exc_info:
            manager.test_connectivity()

        assert secret not in str(exc_info.value)
        assert "[REDACTED]" in str(exc_info.value)

    def test_resolve_user_by_email_fallback_and_ambiguous_error(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        logger = _RecordingLogger()
        manager = _make_manager(script_session, logger=logger)

        user = manager.resolve_user("alice@example.com")
        assert user["id"] == "u-alice"
        assert any("exact email" in msg for msg in logger.info_messages)

        keycloak_product.users_by_realm["corp"]["u-alice-2"] = {
            "id": "u-alice-2",
            "username": "alice2",
            "email": "alice@example.com",
        }
        with pytest.raises(KeycloakAmbiguousUserError):
            manager.resolve_user("alice@example.com")

    def test_set_user_enabled_preserves_custom_attributes(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        manager = _make_manager(script_session)

        updated = manager.set_user_enabled("u-alice", enabled=False)

        assert updated["enabled"] is False
        assert updated["attributes"] == {"department": ["Security"], "employeeId": ["E1001"]}
        assert keycloak_product.users_by_realm["corp"]["u-alice"]["enabled"] is False

    def test_get_user_groups_pagination_and_limit(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        keycloak_product.groups_by_user["u-alice"] = [
            {"id": f"g-{i}", "name": f"Group {i}", "path": f"/Group {i}"} for i in range(5)
        ]
        manager = _make_manager(script_session)

        groups = manager.get_user_groups("u-alice", max_results=3)
        assert len(groups) == 3

    def test_resolve_user_group_by_name_path_and_ambiguity(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        keycloak_product.groups_by_user["u-alice"] = [
            {"id": "g-1", "name": "Admins", "path": "/Engineering/Admins"},
            {"id": "g-2", "name": "Admins", "path": "/IT/Admins"},
        ]
        manager = _make_manager(script_session)

        with pytest.raises(KeycloakManagerError, match="full group path"):
            manager.resolve_user_group("u-alice", "Admins")

        group = manager.resolve_user_group("u-alice", "/IT/Admins")
        assert group["id"] == "g-2"

        with pytest.raises(KeycloakNotFoundError):
            manager.resolve_user_group("u-alice", "/Missing")

    def test_get_user_events_uses_yyyy_mm_dd_and_millisecond_filtering(
        self,
        script_session: KeycloakSession,
    ) -> None:
        manager = _make_manager(script_session)
        start = datetime(2025, 12, 14, 11, 30, 0, tzinfo=UTC)
        end = datetime(2025, 12, 14, 12, 30, 0, tzinfo=UTC)

        events = manager.get_user_events(
            "u-alice",
            query=UserEventsQuery(start_time=start, end_time=end, max_results=10),
        )

        assert len(events) == 1
        assert events[0]["type"] == "LOGIN_ERROR"
        event_req = next(r for r in script_session.request_history if r.request.url.path.endswith("/events"))
        params = event_req.request.kwargs["params"]
        assert params["dateFrom"] == "2025-12-14"
        assert params["dateTo"] == "2025-12-14"

    def test_get_user_events_skips_and_logs_malformed_events(
        self,
        script_session: KeycloakSession,
        keycloak_product: KeycloakProduct,
    ) -> None:
        keycloak_product.events_by_user["u-alice"].append({"type": "LOGIN_NO_TIME"})
        logger = _RecordingLogger()
        manager = _make_manager(script_session, logger=logger)
        start = datetime(2025, 12, 14, 11, 30, 0, tzinfo=UTC)
        end = datetime(2025, 12, 14, 12, 30, 0, tzinfo=UTC)

        events = manager.get_user_events(
            "u-alice",
            query=UserEventsQuery(start_time=start, end_time=end, max_results=10),
        )

        assert len(events) == 1
        assert any("malformed Keycloak event" in msg for msg in logger.warn_messages)

    def test_execute_actions_email_requires_client_id_with_redirect_uri(
        self,
        script_session: KeycloakSession,
    ) -> None:
        manager = _make_manager(script_session)
        with pytest.raises(KeycloakValidationError, match="Client ID"):
            manager.execute_actions_email(
                "u-alice",
                actions=["UPDATE_PASSWORD"],
                options=ExecuteActionsEmailOptions(redirect_uri="https://app.example.com"),
            )


class TestUtils:
    def test_parse_csv_deduplicates_and_strips(self) -> None:
        assert parse_csv(" alice, bob ,alice, , charlie ") == ["alice", "bob", "charlie"]

    def test_parse_result_limit_bounds(self) -> None:
        assert parse_result_limit("50", "Max") == 50
        with pytest.raises(KeycloakValidationError):
            parse_result_limit("1001", "Max")
        with pytest.raises(KeycloakValidationError):
            parse_result_limit("0", "Max")

    def test_resolve_time_range_relative_and_custom(self) -> None:
        now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=UTC)
        start, end = resolve_time_range("Last 6 Hours", "", "", now=now)
        assert end == now
        assert (end - start).total_seconds() == 6 * 3600

        c_start, c_end = resolve_time_range("Custom", "2026-12-14T00:00:00Z", "2026-12-14T06:00:00Z", now=now)
        assert c_start == datetime(2026, 12, 14, 0, 0, 0, tzinfo=UTC)
        assert c_end == datetime(2026, 12, 14, 6, 0, 0, tzinfo=UTC)

        with pytest.raises(KeycloakValidationError, match="Start Time"):
            resolve_time_range("Custom", "", "", now=now)

        with pytest.raises(KeycloakValidationError, match="End Time"):
            resolve_time_range("Custom", "2026-12-14T10:00:00Z", "2026-12-14T09:00:00Z", now=now)

    def test_normalization_and_enrichment(self) -> None:
        roles = normalize_role_mappings({
            "realmMappings": [{"id": "r1", "name": "user"}],
            "clientMappings": {"app": {"id": "c1", "mappings": [{"id": "r2", "name": "admin"}]}},
        })
        assert len(roles["realm_mappings"]) == 1
        assert roles["client_mappings"][0]["client"] == "app"

        session = normalize_session({"id": "s1", "clients": {"u1": "console"}})
        assert session["clients"] == [{"id": "u1", "name": "console"}]

        enrichment = build_user_enrichment(
            {"id": "u-1", "username": "alice", "enabled": False, "attributes": {"dept": ["Sec"]}},
            realm="corp",
        )
        assert enrichment["Keycloak_realm"] == "corp"
        assert enrichment["Keycloak_enabled"] == "False"
        assert enrichment["Keycloak_attr_dept"] == "Sec"
