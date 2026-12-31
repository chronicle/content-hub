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

"""Shared constants for the Keycloak Google SecOps response integration."""

from __future__ import annotations

INTEGRATION_NAME = "Keycloak"
ENRICHMENT_PREFIX = "Keycloak"

DEFAULT_TIMEOUT_SECONDS = 30
DEFAULT_PAGE_SIZE = 100
DEFAULT_MAX_RESULTS = 50
MIN_RESULTS_LIMIT = 1
MAX_RESULTS_LIMIT = 1000
TOKEN_EXPIRY_BUFFER_SECONDS = 30
DEFAULT_TOKEN_TTL_SECONDS = 60
MAX_ERROR_BODY_CHARS = 500
MAX_AUTH_ATTEMPTS = 2

# Standardized relative time frames (mapped to hours in utils.py).
TIME_FRAME_CUSTOM = "Custom"
TIME_FRAME_DEFAULT = "Last Hour"
TIME_FRAME_HOURS: dict[str, int] = {
    "Last Hour": 1,
    "Last 6 Hours": 6,
    "Last 24 Hours": 24,
    "Last Week": 24 * 7,
    "Last Month": 24 * 30,
}
TIME_FRAME_OPTIONS: tuple[str, ...] = (
    *TIME_FRAME_HOURS.keys(),
    TIME_FRAME_CUSTOM,
)

# Integration configuration property names (must match definition.yaml).
CONFIG_API_ROOT = "API Root"
CONFIG_REALM = "Realm"
CONFIG_AUTH_REALM = "Auth Realm"
CONFIG_CLIENT_ID = "Client ID"
CONFIG_CLIENT_SECRET = "Client Secret"  # ruff:ignore[hardcoded-password-string]
CONFIG_VERIFY_SSL = "Verify SSL"

# Action names (must match actions/*.yaml name values).
ACTION_PING = "Ping"
ACTION_GET_REALMS = "Get Realms"
ACTION_GET_USER_METADATA = "Get User Metadata"
ACTION_GET_GROUP_MEMBERSHIP = "Get Group Membership"
ACTION_GET_USER_ROLES = "Get User Roles"
ACTION_LIST_USER_SESSIONS = "List User Sessions"
ACTION_GET_USER_EVENTS = "Get User Events"
ACTION_DISABLE_USER_ACCOUNT = "Disable User Account"
ACTION_ENABLE_USER_ACCOUNT = "Enable User Account"
ACTION_REVOKE_USER_SESSIONS = "Revoke User Sessions"
ACTION_REMOVE_USER_FROM_GROUP = "Remove User from Group"
ACTION_EXECUTE_USER_ACTIONS_EMAIL = "Execute User Actions Email"
