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

"""HTTP client for the Keycloak Admin REST API using OAuth2 client credentials."""

from __future__ import annotations

import time
from dataclasses import dataclass
from http import HTTPStatus
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import quote, urlparse

import requests
from TIPCommon.extraction import extract_configuration_param

from .constants import (
    CONFIG_API_ROOT,
    CONFIG_AUTH_REALM,
    CONFIG_CLIENT_ID,
    CONFIG_CLIENT_SECRET,
    CONFIG_REALM,
    CONFIG_VERIFY_SSL,
    DEFAULT_PAGE_SIZE,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_TOKEN_TTL_SECONDS,
    INTEGRATION_NAME,
    MAX_AUTH_ATTEMPTS,
    MAX_ERROR_BODY_CHARS,
    TOKEN_EXPIRY_BUFFER_SECONDS,
)
from .exceptions import (
    KeycloakAmbiguousUserError,
    KeycloakAuthError,
    KeycloakManagerError,
    KeycloakNotFoundError,
    KeycloakValidationError,
)

if TYPE_CHECKING:
    from datetime import datetime

    from soar_sdk.SiemplifyAction import SiemplifyAction

    class KeycloakLogger(Protocol):
        """Minimal logger interface compatible with ``SiemplifyLogger`` and ``TIPCommon``."""

        def debug(self, message: str, /) -> None:
            """Log a debug message."""

        def info(self, message: str, /) -> None:
            """Log an informational message."""

        def warn(self, message: str, /) -> None:
            """Log a warning message."""

        def error(self, message: str, /) -> None:
            """Log an error message."""


@dataclass(frozen=True, slots=True)
class KeycloakConfig:
    """Configuration for connecting to a Keycloak server."""

    api_root: str
    default_realm: str
    client_id: str
    client_secret: str
    auth_realm: str | None = None
    verify_ssl: bool = True
    timeout: int = DEFAULT_TIMEOUT_SECONDS


@dataclass(frozen=True, slots=True)
class UserEventsQuery:
    """Query options for retrieving stored Keycloak user events."""

    realm: str | None = None
    event_types: list[str] | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    max_results: int | None = None


@dataclass(frozen=True, slots=True)
class ExecuteActionsEmailOptions:
    """Optional parameters for sending a Keycloak execute-actions email."""

    realm: str | None = None
    lifespan: int | None = None
    client_id: str | None = None
    redirect_uri: str | None = None


def _encode_segment(value: str, field_name: str) -> str:
    """Validate and percent-encode a single URL path segment.

    Args:
        value: Raw path segment value.
        field_name: Logical field name used in error messages.

    Returns:
        The percent-encoded URL segment.

    Raises:
        KeycloakValidationError: If the value is empty or whitespace-only.

    """
    cleaned = value.strip() if isinstance(value, str) else ""
    if not cleaned:
        msg = f"'{field_name}' must not be empty."
        raise KeycloakValidationError(msg)
    return quote(cleaned, safe="")


def _validate_api_root(api_root: str) -> str:
    """Validate that the configured API root is an HTTP(S) base URL.

    Args:
        api_root: Configured Keycloak server URL.

    Returns:
        Normalized base URL without a trailing slash.

    Raises:
        KeycloakValidationError: If the URL lacks an http(s) scheme or host.

    """
    cleaned = (api_root or "").strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        msg = f"'{CONFIG_API_ROOT}' must be a valid http:// or https:// URL."
        raise KeycloakValidationError(msg)
    return cleaned


def _extract_error_detail(response: requests.Response) -> str:
    """Extract a concise, safe error message from a Keycloak HTTP response.

    Args:
        response: HTTP response returned by Keycloak.

    Returns:
        Truncated error description safe for logging and action output.

    """
    try:
        payload = response.json()
    except ValueError:
        text = (response.text or "").strip()
        if len(text) > MAX_ERROR_BODY_CHARS:
            text = f"{text[:MAX_ERROR_BODY_CHARS]}..."
        return text or response.reason or "Unknown error"

    if isinstance(payload, dict):
        for key in ("errorMessage", "error_description", "error"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    rendered = str(payload)
    if len(rendered) > MAX_ERROR_BODY_CHARS:
        rendered = f"{rendered[:MAX_ERROR_BODY_CHARS]}..."
    return rendered


def _expect_list(payload: object, path: str) -> list[dict[str, Any]]:
    """Verify that a decoded JSON payload is a list.

    Args:
        payload: Decoded JSON value.
        path: Request path used in error reporting.

    Returns:
        The validated list payload.

    Raises:
        KeycloakManagerError: If the payload is not a list.

    """
    if not isinstance(payload, list):
        msg = f"Expected list response from {path}, got {type(payload).__name__}."
        raise KeycloakManagerError(msg)
    return payload


def _expect_dict(payload: object, path: str) -> dict[str, Any]:
    """Verify that a decoded JSON payload is a dictionary.

    Args:
        payload: Decoded JSON value.
        path: Request path used in error reporting.

    Returns:
        The validated dictionary payload.

    Raises:
        KeycloakManagerError: If the payload is not a dictionary.

    """
    if not isinstance(payload, dict):
        msg = f"Expected object response from {path}, got {type(payload).__name__}."
        raise KeycloakManagerError(msg)
    return payload


def _extract_event_timestamp(event: object) -> float | None:
    """Extract a valid numeric epoch-millisecond timestamp from a Keycloak event.

    Args:
        event: Candidate event object from the Keycloak API.

    Returns:
        Numeric timestamp in epoch milliseconds, or None when malformed.

    """
    event_time = event.get("time") if isinstance(event, dict) else None
    if isinstance(event_time, bool) or not isinstance(event_time, (int, float)):
        return None
    return event_time


def _timestamp_in_window(
    event_time: float,
    start_ms: int | None,
    end_ms: int | None,
) -> bool:
    """Check whether an epoch-millisecond timestamp falls within the requested bounds.

    Args:
        event_time: Numeric event timestamp in epoch milliseconds.
        start_ms: Inclusive lower timestamp bound in epoch milliseconds.
        end_ms: Inclusive upper timestamp bound in epoch milliseconds.

    Returns:
        True when ``event_time`` lies within ``[start_ms, end_ms]``.

    """
    if start_ms is not None and event_time < start_ms:
        return False
    return not (end_ms is not None and event_time > end_ms)


class KeycloakManager:
    """Wrapper around the Keycloak Admin REST API."""

    def __init__(
        self,
        config: KeycloakConfig,
        *,
        logger: KeycloakLogger | None = None,
        session: requests.Session | None = None,
    ) -> None:
        """Initialize the Keycloak API manager.

        Args:
            config: Connection and OAuth2 client-credentials configuration.
            logger: Optional SOAR logger instance.
            session: Optional preconfigured ``requests.Session`` for HTTP calls.

        Raises:
            KeycloakValidationError: If required configuration values are missing or invalid.

        """
        self.api_root = _validate_api_root(config.api_root)
        self.default_realm = (config.default_realm or "").strip()
        if not self.default_realm:
            msg = f"'{CONFIG_REALM}' must not be empty."
            raise KeycloakValidationError(msg)
        self.auth_realm = (config.auth_realm or "").strip() or self.default_realm
        self.client_id = (config.client_id or "").strip()
        if not self.client_id:
            msg = f"'{CONFIG_CLIENT_ID}' must not be empty."
            raise KeycloakValidationError(msg)
        if not config.client_secret:
            msg = f"'{CONFIG_CLIENT_SECRET}' must not be empty."
            raise KeycloakValidationError(msg)
        self._client_secret = config.client_secret
        self.verify_ssl = bool(config.verify_ssl)
        self.timeout = config.timeout
        self.logger = logger
        self.session = session or requests.Session()
        self.session.verify = self.verify_ssl
        self._access_token: str | None = None
        self._token_expires_at: float = 0.0

    def __repr__(self) -> str:
        return (
            f"KeycloakManager(api_root={self.api_root!r}, "
            f"default_realm={self.default_realm!r}, "
            f"auth_realm={self.auth_realm!r}, "
            f"client_id={self.client_id!r})"
        )

    def _redact(self, message: str) -> str:
        """Mask client secrets and bearer tokens in error messages.

        Args:
            message: Raw error text.

        Returns:
            Sanitized error text with secret values redacted.

        """
        if self._client_secret and self._client_secret in message:
            message = message.replace(self._client_secret, "[REDACTED]")
        if self._access_token and self._access_token in message:
            message = message.replace(self._access_token, "[REDACTED]")
        return message

    def _log_info(self, message: str) -> None:
        """Emit a redacted informational log entry when a logger is configured.

        Args:
            message: Informational message to record.

        """
        if self.logger is not None:
            self.logger.info(self._redact(message))

    def _log_warn(self, message: str) -> None:
        """Emit a redacted warning log entry when a logger is configured.

        Args:
            message: Warning message to record.

        """
        if self.logger is not None:
            self.logger.warn(self._redact(message))

    def resolve_realm(self, realm: str | None = None) -> str:
        """Return the explicit realm override when supplied, else default_realm.

        Args:
            realm: Optional realm name override.

        Returns:
            Effective target realm name.

        """
        if realm is not None and realm.strip():
            return realm.strip()
        return self.default_realm

    def _get_access_token(self, *, force_refresh: bool = False) -> str:
        """Return a cached bearer token or fetch a new one via client credentials.

        Args:
            force_refresh: When True, bypass any cached token and request a new one.

        Returns:
            Active OAuth2 bearer access token.

        Raises:
            KeycloakAuthError: If token acquisition fails or returns an invalid payload.

        """
        now = time.monotonic()
        if not force_refresh and self._access_token and now < self._token_expires_at:
            return self._access_token

        encoded_auth_realm = _encode_segment(self.auth_realm, CONFIG_AUTH_REALM)
        token_url = f"{self.api_root}/realms/{encoded_auth_realm}/protocol/openid-connect/token"
        try:
            response = self.session.post(
                token_url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.client_id,
                    "client_secret": self._client_secret,
                },
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            msg = self._redact(f"Failed to contact Keycloak token endpoint: {exc}")
            raise KeycloakAuthError(msg) from exc

        if response.status_code >= HTTPStatus.BAD_REQUEST:
            detail = self._redact(_extract_error_detail(response))
            msg = f"Authentication failed (HTTP {response.status_code}): {detail}"
            raise KeycloakAuthError(msg)

        try:
            payload = response.json()
        except ValueError as exc:
            msg = "Keycloak token endpoint returned a non-JSON response."
            raise KeycloakAuthError(msg) from exc

        if not isinstance(payload, dict):
            msg = "Keycloak token response is not a JSON object."
            raise KeycloakAuthError(msg)

        token = payload.get("access_token")
        if not isinstance(token, str) or not token:
            msg = "Keycloak token response did not include an access_token."
            raise KeycloakAuthError(msg)

        raw_ttl = payload.get("expires_in", DEFAULT_TOKEN_TTL_SECONDS)
        try:
            ttl = max(0.0, float(raw_ttl))
        except (TypeError, ValueError):
            self._log_warn(
                f"Invalid 'expires_in' value in Keycloak token response; defaulting to {DEFAULT_TOKEN_TTL_SECONDS}s."
            )
            ttl = float(DEFAULT_TOKEN_TTL_SECONDS)

        self._access_token = token
        self._token_expires_at = now + max(0.0, ttl - TOKEN_EXPIRY_BUFFER_SECONDS)
        return token

    def _raise_for_status(self, response: requests.Response) -> None:
        """Translate HTTP error responses into typed Keycloak exceptions.

        Args:
            response: Completed HTTP response.

        Raises:
            KeycloakAuthError: On HTTP 401 or 403 responses.
            KeycloakNotFoundError: On HTTP 404 responses.
            KeycloakManagerError: On other HTTP 4xx/5xx responses.

        """
        if response.status_code < HTTPStatus.BAD_REQUEST:
            return
        detail = self._redact(_extract_error_detail(response))
        if response.status_code == HTTPStatus.UNAUTHORIZED:
            msg = f"Unauthorized Keycloak API request (HTTP 401): {detail}"
            raise KeycloakAuthError(msg)
        if response.status_code == HTTPStatus.FORBIDDEN:
            msg = (
                f"Forbidden Keycloak API request (HTTP 403): {detail}. "
                "Verify the service account has the required realm-management roles."
            )
            raise KeycloakAuthError(msg)
        if response.status_code == HTTPStatus.NOT_FOUND:
            msg = f"Keycloak resource not found (HTTP 404): {detail}"
            raise KeycloakNotFoundError(msg)
        msg = f"Keycloak API error (HTTP {response.status_code}): {detail}"
        raise KeycloakManagerError(msg)

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: object = None,
        expect_json: bool = True,
    ) -> object:
        """Execute an authenticated Admin REST API request with a single 401 retry.

        Args:
            method: HTTP method (GET, POST, PUT, DELETE).
            path: API path appended to ``api_root``.
            params: Optional query string parameters.
            json_body: Optional JSON request payload.
            expect_json: Whether to parse and return the JSON response body.

        Returns:
            Decoded JSON payload, or None when no JSON body is expected.

        Raises:
            KeycloakManagerError: On network, empty response, or JSON decoding errors.

        """
        url = f"{self.api_root}{path}"
        response: requests.Response | None = None

        for attempt in range(MAX_AUTH_ATTEMPTS):
            token = self._get_access_token(force_refresh=(attempt == 1))
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            }
            try:
                response = self.session.request(
                    method=method,
                    url=url,
                    headers=headers,
                    params=params,
                    json=json_body,
                    timeout=self.timeout,
                )
            except requests.RequestException as exc:
                msg = self._redact(f"Keycloak API request failed: {exc}")
                raise KeycloakManagerError(msg) from exc

            if response.status_code == HTTPStatus.UNAUTHORIZED and attempt == 0:
                self._log_info(
                    f"Keycloak API returned HTTP 401 for {method} {path}; refreshing access token and retrying once."
                )
                self._access_token = None
                self._token_expires_at = 0.0
                continue
            break

        if response is None:
            msg = "Keycloak API returned no response."
            raise KeycloakManagerError(msg)

        self._raise_for_status(response)

        if not expect_json or response.status_code == HTTPStatus.NO_CONTENT or not response.content:
            return None

        try:
            return response.json()
        except ValueError as exc:
            msg = f"Keycloak API returned a non-JSON response (HTTP {response.status_code})."
            raise KeycloakManagerError(msg) from exc

    def _get_paginated_list(
        self,
        path: str,
        *,
        base_params: dict[str, Any] | None = None,
        max_results: int | None = None,
        page_size: int = DEFAULT_PAGE_SIZE,
    ) -> list[dict[str, Any]]:
        """Collect records across Keycloak ``first``/``max`` paginated list endpoints.

        Args:
            path: Admin REST API list endpoint path.
            base_params: Additional query parameters preserved across pages.
            max_results: Optional upper bound on total returned items.
            page_size: Maximum items requested per API call.

        Returns:
            Combined list of records up to ``max_results``.

        """
        collected: list[dict[str, Any]] = []
        offset = 0

        while True:
            batch_size = page_size
            if max_results is not None:
                remaining = max_results - len(collected)
                if remaining <= 0:
                    break
                batch_size = min(batch_size, remaining)

            params = dict(base_params or {})
            params["first"] = offset
            params["max"] = batch_size

            page = _expect_list(self._request("GET", path, params=params), path)
            if not page:
                break

            collected.extend(page)
            if len(page) < batch_size:
                break
            offset += len(page)

        return collected[:max_results] if max_results is not None else collected

    def test_connectivity(self) -> dict[str, Any]:
        """Verify authentication and read access to the configured default realm.

        Returns:
            Realm representation returned by Keycloak.

        """
        encoded_realm = _encode_segment(self.default_realm, CONFIG_REALM)
        path = f"/admin/realms/{encoded_realm}"
        return _expect_dict(self._request("GET", path), path)

    def get_realms(
        self,
        *,
        brief_representation: bool = False,
        max_results: int | None = None,
    ) -> list[dict[str, Any]]:
        """List accessible Keycloak realms.

        Args:
            brief_representation: Whether to request brief realm representations.
            max_results: Optional maximum number of realms to return.

        Returns:
            List of realm representation dictionaries.

        """
        params: dict[str, Any] = {}
        if brief_representation:
            params["briefRepresentation"] = "true"
        path = "/admin/realms"
        realms = _expect_list(self._request("GET", path, params=params), path)
        return realms[:max_results] if max_results is not None else realms

    def _search_users_exact(
        self,
        encoded_realm: str,
        field: str,
        value: str,
    ) -> list[dict[str, Any]]:
        """Query Keycloak for users matching an exact attribute value.

        Args:
            encoded_realm: URL-encoded realm name.
            field: Query parameter field name (``username`` or ``email``).
            value: Exact value to match.

        Returns:
            List of matching user representations.

        """
        path = f"/admin/realms/{encoded_realm}/users"
        return _expect_list(
            self._request("GET", path, params={field: value, "exact": "true"}),
            path,
        )

    def resolve_user(
        self,
        identifier: str,
        *,
        realm: str | None = None,
    ) -> dict[str, Any]:
        """Resolve a user by exact username, or by exact email if it contains '@'.

        Args:
            identifier: Username or email address to locate.
            realm: Optional realm override.

        Returns:
            Single matched user representation containing an ``id`` field.

        Raises:
            KeycloakValidationError: If identifier is blank.
            KeycloakNotFoundError: If no user matches.
            KeycloakAmbiguousUserError: If multiple users match.
            KeycloakManagerError: If the matched record has no ``id`` field.

        """
        target_realm = self.resolve_realm(realm)
        encoded_realm = _encode_segment(target_realm, CONFIG_REALM)
        cleaned = (identifier or "").strip()
        if not cleaned:
            msg = "User identifier must not be empty."
            raise KeycloakValidationError(msg)

        matches = self._search_users_exact(encoded_realm, "username", cleaned)
        if not matches and "@" in cleaned:
            self._log_info(
                f"No exact username match for '{cleaned}' in realm '{target_realm}'; retrying lookup by exact email."
            )
            matches = self._search_users_exact(encoded_realm, "email", cleaned)

        if not matches:
            msg = f"User '{cleaned}' was not found in realm '{target_realm}'."
            raise KeycloakNotFoundError(msg)
        if len(matches) > 1:
            msg = f"Multiple users ({len(matches)}) matched '{cleaned}' in realm '{target_realm}'."
            raise KeycloakAmbiguousUserError(msg)
        user = matches[0]
        if not isinstance(user, dict) or not user.get("id"):
            msg = f"Matched user record for '{cleaned}' is missing an 'id' field."
            raise KeycloakManagerError(msg)
        return user

    def get_user(
        self,
        user_id: str,
        *,
        realm: str | None = None,
    ) -> dict[str, Any]:
        """Return the full UserRepresentation for a user ID.

        Args:
            user_id: Keycloak internal user UUID.
            realm: Optional realm override.

        Returns:
            User representation dictionary.

        """
        encoded_realm = _encode_segment(self.resolve_realm(realm), CONFIG_REALM)
        encoded_user_id = _encode_segment(user_id, "user_id")
        path = f"/admin/realms/{encoded_realm}/users/{encoded_user_id}"
        return _expect_dict(self._request("GET", path), path)

    def get_user_groups(
        self,
        user_id: str,
        *,
        realm: str | None = None,
        brief_representation: bool = False,
        max_results: int | None = None,
    ) -> list[dict[str, Any]]:
        """List groups to which a user belongs.

        Args:
            user_id: Keycloak internal user UUID.
            realm: Optional realm override.
            brief_representation: Whether to request brief group representations.
            max_results: Optional maximum number of groups to return.

        Returns:
            List of group representation dictionaries.

        """
        encoded_realm = _encode_segment(self.resolve_realm(realm), CONFIG_REALM)
        encoded_user_id = _encode_segment(user_id, "user_id")
        path = f"/admin/realms/{encoded_realm}/users/{encoded_user_id}/groups"
        base_params: dict[str, Any] = {}
        if brief_representation:
            base_params["briefRepresentation"] = "true"
        return self._get_paginated_list(
            path,
            base_params=base_params,
            max_results=max_results,
        )

    def get_user_role_mappings(
        self,
        user_id: str,
        *,
        realm: str | None = None,
    ) -> dict[str, Any]:
        """Return assigned realm and client role mappings for a user.

        Args:
            user_id: Keycloak internal user UUID.
            realm: Optional realm override.

        Returns:
            Role mappings dictionary containing ``realmMappings`` and ``clientMappings``.

        """
        encoded_realm = _encode_segment(self.resolve_realm(realm), CONFIG_REALM)
        encoded_user_id = _encode_segment(user_id, "user_id")
        path = f"/admin/realms/{encoded_realm}/users/{encoded_user_id}/role-mappings"
        return _expect_dict(self._request("GET", path), path)

    def get_user_sessions(
        self,
        user_id: str,
        *,
        realm: str | None = None,
        max_results: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return active online user sessions.

        Args:
            user_id: Keycloak internal user UUID.
            realm: Optional realm override.
            max_results: Optional maximum number of sessions to return.

        Returns:
            List of active session dictionaries.

        """
        encoded_realm = _encode_segment(self.resolve_realm(realm), CONFIG_REALM)
        encoded_user_id = _encode_segment(user_id, "user_id")
        path = f"/admin/realms/{encoded_realm}/users/{encoded_user_id}/sessions"
        sessions = _expect_list(self._request("GET", path), path)
        return sessions[:max_results] if max_results is not None else sessions

    def _collect_windowed_events(
        self,
        path: str,
        base_params: dict[str, Any],
        *,
        start_ms: int | None,
        end_ms: int | None,
        max_results: int | None,
    ) -> list[dict[str, Any]]:
        """Page through Keycloak events and retain entries inside the millisecond window.

        Args:
            path: Realm events endpoint path.
            base_params: Base query parameters including user and date bounds.
            start_ms: Inclusive lower timestamp bound in epoch milliseconds.
            end_ms: Inclusive upper timestamp bound in epoch milliseconds.
            max_results: Optional upper bound on returned events.

        Returns:
            Filtered list of event dictionaries.

        """
        collected: list[dict[str, Any]] = []
        offset = 0
        while True:
            params = dict(base_params)
            params["first"] = offset
            params["max"] = DEFAULT_PAGE_SIZE
            page = _expect_list(self._request("GET", path, params=params), path)
            if not page:
                break
            for event in page:
                event_time = _extract_event_timestamp(event)
                if event_time is None:
                    self._log_warn("Skipping malformed Keycloak event missing a numeric 'time' field.")
                    continue
                if _timestamp_in_window(event_time, start_ms, end_ms):
                    collected.append(event)
                    if max_results is not None and len(collected) >= max_results:
                        return collected[:max_results]
            if len(page) < DEFAULT_PAGE_SIZE:
                break
            offset += len(page)
        return collected

    def get_user_events(
        self,
        user_id: str,
        query: UserEventsQuery | None = None,
    ) -> list[dict[str, Any]]:
        """Return stored realm events for a user filtered to an optional UTC window.

        Args:
            user_id: Keycloak internal user UUID.
            query: Optional query filters (realm, event types, time bounds, max results).

        Returns:
            List of matching event dictionaries.

        """
        opts = query or UserEventsQuery()
        encoded_realm = _encode_segment(self.resolve_realm(opts.realm), CONFIG_REALM)
        path = f"/admin/realms/{encoded_realm}/events"
        base_params: dict[str, Any] = {"user": user_id.strip()}
        if opts.event_types:
            base_params["type"] = opts.event_types

        start_ms = int(opts.start_time.timestamp() * 1000) if opts.start_time is not None else None
        end_ms = int(opts.end_time.timestamp() * 1000) if opts.end_time is not None else None
        # Use YYYY-MM-DD for broad Keycloak compatibility (full ISO 8601 is rejected),
        # then filter precisely by each event's millisecond epoch timestamp below.
        if opts.start_time is not None:
            base_params["dateFrom"] = opts.start_time.strftime("%Y-%m-%d")
        if opts.end_time is not None:
            base_params["dateTo"] = opts.end_time.strftime("%Y-%m-%d")

        if start_ms is None and end_ms is None:
            return self._get_paginated_list(
                path,
                base_params=base_params,
                max_results=opts.max_results,
            )

        return self._collect_windowed_events(
            path,
            base_params,
            start_ms=start_ms,
            end_ms=end_ms,
            max_results=opts.max_results,
        )

    def set_user_enabled(
        self,
        user_id: str,
        *,
        enabled: bool,
        realm: str | None = None,
    ) -> dict[str, Any]:
        """Update a user's enabled flag using read-modify-write to preserve attributes.

        Args:
            user_id: Keycloak internal user UUID.
            enabled: Target enabled state for the account.
            realm: Optional realm override.

        Returns:
            Updated user representation sent to Keycloak.

        """
        target_realm = self.resolve_realm(realm)
        current_user = self.get_user(user_id, realm=target_realm)
        updated_user = dict(current_user)
        updated_user["enabled"] = bool(enabled)

        encoded_realm = _encode_segment(target_realm, CONFIG_REALM)
        encoded_user_id = _encode_segment(user_id, "user_id")
        path = f"/admin/realms/{encoded_realm}/users/{encoded_user_id}"
        self._request("PUT", path, json_body=updated_user, expect_json=False)
        return updated_user

    def logout_user(self, user_id: str, *, realm: str | None = None) -> None:
        """Log a user out of all active sessions and invalidate refresh tokens.

        Args:
            user_id: Keycloak internal user UUID.
            realm: Optional realm override.

        """
        encoded_realm = _encode_segment(self.resolve_realm(realm), CONFIG_REALM)
        encoded_user_id = _encode_segment(user_id, "user_id")
        path = f"/admin/realms/{encoded_realm}/users/{encoded_user_id}/logout"
        self._request("POST", path, expect_json=False)

    def resolve_user_group(
        self,
        user_id: str,
        group_name: str,
        *,
        realm: str | None = None,
    ) -> dict[str, Any]:
        """Resolve a group by exact name or full path within a user's memberships.

        Args:
            user_id: Keycloak internal user UUID.
            group_name: Exact group name or full group path starting with ``/``.
            realm: Optional realm override.

        Returns:
            Single matched group representation dictionary.

        Raises:
            KeycloakValidationError: If ``group_name`` is blank.
            KeycloakNotFoundError: If the user is not in a matching group.
            KeycloakManagerError: If multiple groups match or the group lacks an ``id``.

        """
        target_realm = self.resolve_realm(realm)
        cleaned = (group_name or "").strip()
        if not cleaned:
            msg = "Parameter 'Group Name' must not be empty."
            raise KeycloakValidationError(msg)
        groups = self.get_user_groups(
            user_id,
            realm=target_realm,
            brief_representation=True,
        )
        field = "path" if cleaned.startswith("/") else "name"
        matches: list[dict[str, Any]] = []
        for group in groups:
            if not isinstance(group, dict):
                self._log_warn("Skipping malformed non-object group entry returned by Keycloak.")
                continue
            if group.get(field) == cleaned:
                matches.append(group)
        if not matches:
            msg = f"User '{user_id}' is not a member of group '{cleaned}' in realm '{target_realm}'."
            raise KeycloakNotFoundError(msg)
        if len(matches) > 1:
            paths = ", ".join(str(group.get("path") or group.get("id")) for group in matches)
            msg = f"Multiple groups named '{cleaned}' matched ({paths}). Specify the full group path starting with '/'."
            raise KeycloakManagerError(msg)
        group = matches[0]
        if not group.get("id"):
            msg = f"Matched group '{cleaned}' is missing an 'id' field."
            raise KeycloakManagerError(msg)
        return group

    def remove_user_from_group(
        self,
        user_id: str,
        group_id: str,
        *,
        realm: str | None = None,
    ) -> None:
        """Remove a user from the specified Keycloak group ID.

        Args:
            user_id: Keycloak internal user UUID.
            group_id: Keycloak group UUID.
            realm: Optional realm override.

        """
        encoded_realm = _encode_segment(self.resolve_realm(realm), CONFIG_REALM)
        encoded_user_id = _encode_segment(user_id, "user_id")
        encoded_group_id = _encode_segment(group_id, "Group ID")
        path = f"/admin/realms/{encoded_realm}/users/{encoded_user_id}/groups/{encoded_group_id}"
        self._request("DELETE", path, expect_json=False)

    def execute_actions_email(
        self,
        user_id: str,
        actions: list[str],
        options: ExecuteActionsEmailOptions | None = None,
    ) -> None:
        """Send an email prompting the user to complete required account actions.

        Args:
            user_id: Keycloak internal user UUID.
            actions: Non-empty list of Keycloak required-action aliases.
            options: Optional realm, lifespan, client ID, and redirect URI settings.

        Raises:
            KeycloakValidationError: If ``actions`` is empty or ``redirect_uri`` lacks ``client_id``.

        """
        opts = options or ExecuteActionsEmailOptions()
        if not actions:
            msg = "At least one required action must be provided."
            raise KeycloakValidationError(msg)
        cleaned_client_id = (opts.client_id or "").strip()
        cleaned_redirect_uri = (opts.redirect_uri or "").strip()
        if cleaned_redirect_uri and not cleaned_client_id:
            msg = "Parameter 'Client ID' is required when 'Redirect URI' is specified."
            raise KeycloakValidationError(msg)

        params: dict[str, Any] = {}
        if opts.lifespan is not None:
            params["lifespan"] = opts.lifespan
        if cleaned_client_id:
            params["client_id"] = cleaned_client_id
        if cleaned_redirect_uri:
            params["redirect_uri"] = cleaned_redirect_uri

        encoded_realm = _encode_segment(self.resolve_realm(opts.realm), CONFIG_REALM)
        encoded_user_id = _encode_segment(user_id, "user_id")
        path = f"/admin/realms/{encoded_realm}/users/{encoded_user_id}/execute-actions-email"
        self._request(
            "PUT",
            path,
            params=params or None,
            json_body=actions,
            expect_json=False,
        )


def create_manager(siemplify: SiemplifyAction) -> KeycloakManager:
    """Construct a KeycloakManager from Google SecOps integration parameters.

    Args:
        siemplify: Active ``SiemplifyAction`` runtime context.

    Returns:
        Configured ``KeycloakManager`` instance.

    """
    api_root = str(
        extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name=CONFIG_API_ROOT,
            input_type=str,
            is_mandatory=True,
            print_value=True,
        )
        or ""
    )
    realm = str(
        extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name=CONFIG_REALM,
            input_type=str,
            is_mandatory=True,
            print_value=True,
        )
        or ""
    )
    auth_realm = str(
        extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name=CONFIG_AUTH_REALM,
            default_value="",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        or ""
    )
    client_id = str(
        extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name=CONFIG_CLIENT_ID,
            input_type=str,
            is_mandatory=True,
            print_value=True,
        )
        or ""
    )
    client_secret = str(
        extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name=CONFIG_CLIENT_SECRET,
            input_type=str,
            is_mandatory=True,
            print_value=False,
            remove_whitespaces=False,
        )
        or ""
    )
    verify_ssl = bool(
        extract_configuration_param(
            siemplify,
            provider_name=INTEGRATION_NAME,
            param_name=CONFIG_VERIFY_SSL,
            default_value=True,
            input_type=bool,
            is_mandatory=True,
            print_value=True,
        )
    )
    config = KeycloakConfig(
        api_root=api_root,
        default_realm=realm,
        auth_realm=auth_realm,
        client_id=client_id,
        client_secret=client_secret,
        verify_ssl=verify_ssl,
    )
    return KeycloakManager(config, logger=siemplify.LOGGER)
