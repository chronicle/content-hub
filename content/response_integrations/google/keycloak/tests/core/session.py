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

"""Mock HTTP session routing Keycloak Admin REST API requests."""

from __future__ import annotations

from typing import Any
from urllib.parse import unquote

from integration_testing import router
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession, RouteFunction

from .product import KeycloakProduct


def _get_params(request: MockRequest) -> dict[str, Any]:
    raw_params = request.kwargs.get("params")
    return dict(raw_params) if isinstance(raw_params, dict) else {}


def _path_segments(request: MockRequest) -> list[str]:
    return [unquote(part) for part in request.url.path.strip("/").split("/") if part]


class KeycloakSession(MockSession[MockRequest, MockResponse, KeycloakProduct]):
    """Routed ``MockSession`` simulating Keycloak's token and Admin REST APIs."""

    def get_routed_functions(self) -> list[RouteFunction]:
        return [
            self.token,
            self.list_realms,
            self.get_realm,
            self.search_users,
            self.get_user,
            self.update_user,
            self.list_user_groups,
            self.remove_user_group,
            self.get_role_mappings,
            self.list_sessions,
            self.logout_user,
            self.list_events,
            self.execute_actions_email,
        ]

    @property
    def product(self) -> KeycloakProduct:
        assert self._product is not None
        return self._product

    def _maybe_fail(self) -> MockResponse | None:
        failure = self.product.check_api_failure()
        if failure is not None:
            status_code, body = failure
            return MockResponse(content=body, status_code=status_code)
        return None

    @router.post(r"/realms/[^/]+/protocol/openid-connect/token")
    def token(self, request: MockRequest) -> MockResponse:
        status_code, body = self.product.issue_token()
        return MockResponse(content=body, status_code=status_code)

    @router.get(r"/admin/realms")
    def list_realms(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        return MockResponse(content=self.product.list_realms(), status_code=200)

    @router.get(r"/admin/realms/[^/]+")
    def get_realm(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        realm = _path_segments(request)[2]
        status_code, body = self.product.get_realm(realm)
        return MockResponse(content=body, status_code=status_code)

    @router.get(r"/admin/realms/[^/]+/users")
    def search_users(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        realm = _path_segments(request)[2]
        return MockResponse(content=self.product.search_users(realm, _get_params(request)), status_code=200)

    @router.get(r"/admin/realms/[^/]+/users/[^/]+")
    def get_user(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        parts = _path_segments(request)
        status_code, body = self.product.get_user(parts[2], parts[4])
        return MockResponse(content=body, status_code=status_code)

    @router.put(r"/admin/realms/[^/]+/users/[^/]+")
    def update_user(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        parts = _path_segments(request)
        payload = request.kwargs.get("json") or {}
        status_code, body = self.product.update_user(parts[2], parts[4], payload)
        return MockResponse(content=body, status_code=status_code)

    @router.get(r"/admin/realms/[^/]+/users/[^/]+/groups")
    def list_user_groups(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        parts = _path_segments(request)
        return MockResponse(content=self.product.list_user_groups(parts[4], _get_params(request)), status_code=200)

    @router.delete(r"/admin/realms/[^/]+/users/[^/]+/groups/[^/]+")
    def remove_user_group(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        parts = _path_segments(request)
        status_code, body = self.product.remove_user_group(parts[2], parts[4], parts[6])
        return MockResponse(content=body, status_code=status_code)

    @router.get(r"/admin/realms/[^/]+/users/[^/]+/role-mappings")
    def get_role_mappings(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        parts = _path_segments(request)
        return MockResponse(content=self.product.get_role_mappings(parts[4]), status_code=200)

    @router.get(r"/admin/realms/[^/]+/users/[^/]+/sessions")
    def list_sessions(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        parts = _path_segments(request)
        return MockResponse(content=self.product.list_sessions(parts[4]), status_code=200)

    @router.post(r"/admin/realms/[^/]+/users/[^/]+/logout")
    def logout_user(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        parts = _path_segments(request)
        status_code, body = self.product.logout_user(parts[2], parts[4])
        return MockResponse(content=body, status_code=status_code)

    @router.get(r"/admin/realms/[^/]+/events")
    def list_events(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        return MockResponse(content=self.product.list_events(_get_params(request)), status_code=200)

    @router.put(r"/admin/realms/[^/]+/users/[^/]+/execute-actions-email")
    def execute_actions_email(self, request: MockRequest) -> MockResponse:
        if (failure := self._maybe_fail()) is not None:
            return failure
        parts = _path_segments(request)
        actions = request.kwargs.get("json") or []
        status_code, body = self.product.record_execute_actions_email(
            parts[2],
            parts[4],
            actions,
            _get_params(request),
        )
        return MockResponse(content=body, status_code=status_code)
