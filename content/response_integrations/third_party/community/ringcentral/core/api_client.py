from __future__ import annotations

import dataclasses
import datetime as dt
import time
from typing import TYPE_CHECKING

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
from .exceptions import RingCentralError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    client_id: str
    client_secret: str
    jwt_credential: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        RingCentralError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (
            params.client_secret,
            params.jwt_credential,
        ):
            if secret:
                detail = detail.replace(secret, "***")
        raise RingCentralError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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
        RingCentralError: The access token was refused.
    """
    try:
        response = session.post(
            f"{params.api_root.rstrip('/')}/restapi/oauth/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": params.jwt_credential,
            },
            auth=(params.client_id, params.client_secret),
            timeout=REQUEST_TIMEOUT,
        )
        validate_response(response, params)
        return {"Authorization": f"Bearer {response.json()['access_token']}"}
    except (requests.RequestException, ValueError, KeyError) as error:
        raise RingCentralError(f"Failed to get an access token: {error!r}") from error


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RingCentralApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.params: IntegrationParameters = params
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(self.session, params)

    def _post(self, path: str, body: SingleJson) -> SingleJson:
        """POST with retries on rate limits and server errors."""
        try:
            for attempt in range(1, MAX_ATTEMPTS + 1):
                response = self.session.post(
                    f"{self.api_root}{path}",
                    json=body,
                    headers=self.headers,
                    timeout=REQUEST_TIMEOUT,
                )
                if response.status_code not in RETRY_STATUS_CODES or attempt == MAX_ATTEMPTS:
                    break
                delay = str(response.headers.get("Retry-After", ""))
                time.sleep(min(int(delay) if delay.isdigit() else 2**attempt, MAX_RETRY_DELAY))
            validate_response(response, self.params)
            return response.json()
        except requests.RequestException as error:
            raise RingCentralError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise RingCentralError(f"The server did not return valid JSON: {error}") from error

    def search_audit_trail(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit records between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        results: list[SingleJson] = []
        body = {
            "eventTimeFrom": _iso(start),
            "eventTimeTo": _iso(end),
            "page": 1,
            "perPage": PAGE_SIZE,
        }
        while len(results) < limit:
            path = "/restapi/v1.0/account/~/audit-trail/search"
            records = self._post(path, body).get("records") or []
            results.extend(records)
            if len(records) < PAGE_SIZE:
                break
            body["page"] += 1
        return results[:limit]
