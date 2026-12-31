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

"""In-memory mock Keycloak server model for unit and action tests."""

from __future__ import annotations

from copy import deepcopy
from typing import Any


class KeycloakProduct:
    """Stateful fake Keycloak server backing ``KeycloakSession``."""

    def __init__(self) -> None:
        self.realms: dict[str, dict[str, Any]] = {
            "master": {
                "id": "master",
                "realm": "master",
                "displayName": "Keycloak",
                "enabled": True,
                "sslRequired": "external",
                "registrationAllowed": False,
            },
            "corp": {
                "id": "corp",
                "realm": "corp",
                "displayName": "Corporate Realm",
                "enabled": True,
                "sslRequired": "all",
                "registrationAllowed": False,
            },
        }
        self.users_by_realm: dict[str, dict[str, dict[str, Any]]] = {
            "corp": {
                "u-alice": {
                    "id": "u-alice",
                    "username": "alice",
                    "email": "alice@example.com",
                    "emailVerified": True,
                    "firstName": "Alice",
                    "lastName": "Example",
                    "enabled": True,
                    "totp": True,
                    "createdTimestamp": 1700000000000,
                    "notBefore": 1700000100,
                    "requiredActions": ["CONFIGURE_TOTP"],
                    "attributes": {"department": ["Security"], "employeeId": ["E1001"]},
                },
                "u-bob": {
                    "id": "u-bob",
                    "username": "bob",
                    "email": "bob@example.com",
                    "emailVerified": True,
                    "firstName": "Bob",
                    "lastName": "Example",
                    "enabled": False,
                    "totp": False,
                    "createdTimestamp": 1700000050000,
                    "requiredActions": [],
                    "attributes": {"department": ["Finance"]},
                },
            },
        }
        self.groups_by_user: dict[str, list[dict[str, Any]]] = {
            "u-alice": [
                {
                    "id": "g-admins",
                    "name": "Admins",
                    "path": "/Engineering/Admins",
                    "parentId": "g-eng",
                    "subGroupCount": 0,
                },
                {
                    "id": "g-secops",
                    "name": "SecOps",
                    "path": "/SecOps",
                    "parentId": None,
                    "subGroupCount": 1,
                },
            ],
            "u-bob": [],
        }
        self.roles_by_user: dict[str, dict[str, Any]] = {
            "u-alice": {
                "realmMappings": [
                    {
                        "id": "r-1",
                        "name": "offline_access",
                        "composite": False,
                        "description": "Offline access",
                    }
                ],
                "clientMappings": {
                    "realm-management": {
                        "id": "c-1",
                        "client": "realm-management",
                        "mappings": [
                            {
                                "id": "r-2",
                                "name": "view-users",
                                "composite": False,
                                "description": "View users",
                            }
                        ],
                    }
                },
            },
        }
        self.sessions_by_user: dict[str, list[dict[str, Any]]] = {
            "u-alice": [
                {
                    "id": "sess-1",
                    "username": "alice",
                    "userId": "u-alice",
                    "ipAddress": "198.51.100.10",
                    "start": 1700001000,
                    "lastAccess": 1700002000,
                    "clients": {
                        "uuid-account": "account-console",
                        "uuid-admin": "security-admin-console",
                    },
                }
            ],
        }
        self.events_by_user: dict[str, list[dict[str, Any]]] = {
            "u-alice": [
                {
                    "time": 1765710000000,
                    "type": "LOGIN",
                    "realmId": "corp",
                    "clientId": "account-console",
                    "userId": "u-alice",
                    "sessionId": "sess-1",
                    "ipAddress": "198.51.100.10",
                    "details": {"auth_method": "openid-connect"},
                },
                {
                    "time": 1765713600000,
                    "type": "LOGIN_ERROR",
                    "realmId": "corp",
                    "clientId": "account-console",
                    "userId": "u-alice",
                    "ipAddress": "198.51.100.99",
                    "error": "invalid_user_credentials",
                },
            ],
        }

        self.token_counter = 0
        self.token_expires_in: Any = 300
        self.fail_token_status: int | None = None
        self.fail_token_body: Any = None
        self.fail_api_status: int | None = None
        self.fail_api_body: Any = None
        self.expire_first_api_call = False
        self._expired_once = False

        self.logged_out_users: list[tuple[str, str]] = []
        self.removed_groups: list[tuple[str, str, str]] = []
        self.sent_emails: list[dict[str, Any]] = []
        self.updated_users: list[dict[str, Any]] = []

    def issue_token(self) -> tuple[int, Any]:
        if self.fail_token_status is not None:
            return self.fail_token_status, self.fail_token_body or {"error_description": "Invalid client credentials"}
        self.token_counter += 1
        return 200, {
            "access_token": f"mock-token-{self.token_counter}",
            "expires_in": self.token_expires_in,
            "token_type": "Bearer",
        }

    def check_api_failure(self) -> tuple[int, Any] | None:
        if self.expire_first_api_call and not self._expired_once:
            self._expired_once = True
            return 401, {"error": "HTTP 401 Unauthorized"}
        if self.fail_api_status is not None:
            return self.fail_api_status, self.fail_api_body or {"errorMessage": "Injected API error"}
        return None

    def get_realm(self, realm: str) -> tuple[int, Any]:
        if realm not in self.realms:
            return 404, {"error": "Realm not found."}
        return 200, deepcopy(self.realms[realm])

    def list_realms(self) -> list[dict[str, Any]]:
        return [deepcopy(realm) for realm in self.realms.values()]

    def search_users(self, realm: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        users = list(self.users_by_realm.get(realm, {}).values())
        username = params.get("username")
        email = params.get("email")
        if username is not None:
            target = str(username).casefold()
            return [deepcopy(u) for u in users if str(u.get("username", "")).casefold() == target]
        if email is not None:
            target = str(email).casefold()
            return [deepcopy(u) for u in users if str(u.get("email", "")).casefold() == target]
        return [deepcopy(u) for u in users]

    def get_user(self, realm: str, user_id: str) -> tuple[int, Any]:
        user = self.users_by_realm.get(realm, {}).get(user_id)
        if user is None:
            return 404, {"error": "User not found"}
        return 200, deepcopy(user)

    def update_user(self, realm: str, user_id: str, payload: dict[str, Any]) -> tuple[int, Any]:
        realm_users = self.users_by_realm.get(realm, {})
        if user_id not in realm_users:
            return 404, {"error": "User not found"}
        stored = deepcopy(payload)
        realm_users[user_id] = stored
        self.updated_users.append(stored)
        return 204, ""

    def list_user_groups(self, user_id: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        groups = deepcopy(self.groups_by_user.get(user_id, []))
        first = int(params.get("first", 0))
        max_items = int(params.get("max", len(groups) or 100))
        return groups[first : first + max_items]

    def remove_user_group(self, realm: str, user_id: str, group_id: str) -> tuple[int, Any]:
        self.removed_groups.append((realm, user_id, group_id))
        existing = self.groups_by_user.get(user_id, [])
        self.groups_by_user[user_id] = [g for g in existing if g.get("id") != group_id]
        return 204, ""

    def get_role_mappings(self, user_id: str) -> dict[str, Any]:
        return deepcopy(self.roles_by_user.get(user_id, {"realmMappings": [], "clientMappings": {}}))

    def list_sessions(self, user_id: str) -> list[dict[str, Any]]:
        return deepcopy(self.sessions_by_user.get(user_id, []))

    def logout_user(self, realm: str, user_id: str) -> tuple[int, Any]:
        self.logged_out_users.append((realm, user_id))
        self.sessions_by_user[user_id] = []
        return 204, ""

    def list_events(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        user_id = str(params.get("user", ""))
        events = deepcopy(self.events_by_user.get(user_id, []))
        event_types = params.get("type")
        if event_types:
            allowed = set(event_types if isinstance(event_types, list) else [event_types])
            events = [event for event in events if event.get("type") in allowed]
        first = int(params.get("first", 0))
        max_items = int(params.get("max", len(events) or 100))
        return events[first : first + max_items]

    def record_execute_actions_email(
        self,
        realm: str,
        user_id: str,
        actions: list[str],
        params: dict[str, Any],
    ) -> tuple[int, Any]:
        self.sent_emails.append({
            "realm": realm,
            "user_id": user_id,
            "actions": list(actions),
            "params": dict(params),
        })
        return 204, ""
