from __future__ import annotations

import dataclasses
import datetime as dt
import time
from typing import TYPE_CHECKING
from urllib.parse import quote

import requests
from TIPCommon.base.utils import CreateSession

from .constants import (
    MAX_ATTEMPTS,
    MAX_ERROR_LENGTH,
    MAX_RETRY_DELAY,
    PAGE_SIZE,
    REQUEST_TIMEOUT,
    RETRY_STATUS_CODES,
)
from .exceptions import CheckmarxOneError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    iam_root: str
    tenant_name: str
    client_id: str
    client_secret: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        CheckmarxOneError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (params.client_secret,):
            if secret:
                detail = detail.replace(secret, "***")
        raise CheckmarxOneError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


def create_session(params: IntegrationParameters) -> requests.Session:
    """Create the HTTP session.

    Args:
        params: Settings of the integration.

    Returns:
        A session that follows the "Verify SSL" setting.
    """
    session = CreateSession.create_session()
    session.verify = params.verify_ssl
    return session


def get_headers(session: requests.Session, params: IntegrationParameters) -> dict[str, str]:
    """Build the headers of an API call.

    Args:
        session: HTTP session used to get the access token.
        params: Settings of the integration.

    Returns:
        The headers that authenticate the call.

    Raises:
        CheckmarxOneError: The access token was refused.
    """
    try:
        response = session.post(
            f"{params.iam_root.rstrip('/')}/auth/realms/{quote(params.tenant_name, safe='')}"
            "/protocol/openid-connect/token",
            data={
                "grant_type": "client_credentials",
                "client_id": params.client_id,
                "client_secret": params.client_secret,
            },
            timeout=REQUEST_TIMEOUT,
        )
        validate_response(response, params)
        return {
            "Authorization": f"Bearer {response.json()['access_token']}",
            "Accept": "application/json; version=1.0",
        }
    except (requests.RequestException, ValueError, KeyError) as error:
        raise CheckmarxOneError(f"Failed to get an access token: {error!r}") from error


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class CheckmarxOneApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.params: IntegrationParameters = params
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(self.session, params)

    def _get(self, path: str, params: SingleJson | None = None) -> SingleJson:
        """GET with retries on rate limits, server errors and lost connections."""
        for attempt in range(1, MAX_ATTEMPTS + 1):
            delay = ""
            try:
                response = self.session.get(
                    f"{self.api_root}{path}",
                    params=params,
                    headers=self.headers,
                    timeout=REQUEST_TIMEOUT,
                )
            except requests.RequestException as error:
                if attempt == MAX_ATTEMPTS:
                    raise CheckmarxOneError(f"HTTP request failed: {error}") from error
            else:
                if response.status_code not in RETRY_STATUS_CODES or attempt == MAX_ATTEMPTS:
                    break
                delay = str(response.headers.get("Retry-After", ""))
            time.sleep(min(int(delay) if delay.isdigit() else 2**attempt, MAX_RETRY_DELAY))
        validate_response(response, self.params)
        try:
            return response.json() or {}
        except ValueError as error:
            raise CheckmarxOneError(f"The server did not return valid JSON: {error}") from error

    def search_audit_events(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit events between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        results: list[SingleJson] = []
        while len(results) < limit:
            params = {
                "startDate": _iso(start),
                "endDate": _iso(end),
                "offset": len(results),
                "limit": PAGE_SIZE,
            }
            events = self._get("/api/audit-events/", params).get("events") or []
            results.extend(events)
            if len(events) < PAGE_SIZE:
                break
        return results[:limit]
