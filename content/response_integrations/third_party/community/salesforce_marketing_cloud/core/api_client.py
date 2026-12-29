from __future__ import annotations

import dataclasses
import datetime as dt
import time
from typing import TYPE_CHECKING

import requests
from TIPCommon.base.utils import CreateSession

from .constants import (
    MAX_ATTEMPTS,
    MAX_RETRY_DELAY,
    PAGE_SIZE,
    REQUEST_TIMEOUT,
    RETRY_STATUS_CODES,
)
from .exceptions import MarketingCloudError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    auth_root: str
    client_id: str
    client_secret: str
    verify_ssl: bool


def validate_response(response: requests.Response) -> None:
    """Raise a readable error when the server refuses the request."""
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        raise MarketingCloudError(f"{error}") from error


def create_session(params: IntegrationParameters) -> requests.Session:
    session = CreateSession.create_session()
    session.verify = params.verify_ssl
    return session


def get_headers(session: requests.Session, params: IntegrationParameters) -> dict[str, str]:
    """Return the headers of an API call."""
    try:
        response = session.post(
            f"{params.auth_root.rstrip('/')}/v2/token",
            json={
                "grant_type": "client_credentials",
                "client_id": params.client_id,
                "client_secret": params.client_secret,
            },
            timeout=REQUEST_TIMEOUT,
        )
        validate_response(response)
        return {"Authorization": f"Bearer {response.json()['access_token']}"}
    except (requests.RequestException, ValueError, KeyError) as error:
        raise MarketingCloudError(f"Failed to get an access token: {error!r}") from error


class MarketingCloudApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(self.session, params)

    def _get(self, path: str, params: SingleJson | None = None) -> SingleJson:
        """GET with retries on rate limits and server errors."""
        try:
            for attempt in range(1, MAX_ATTEMPTS + 1):
                response = self.session.get(
                    f"{self.api_root}{path}",
                    params=params,
                    headers=self.headers,
                    timeout=REQUEST_TIMEOUT,
                )
                if response.status_code not in RETRY_STATUS_CODES or attempt == MAX_ATTEMPTS:
                    break
                delay = str(response.headers.get("Retry-After", ""))
                time.sleep(min(int(delay) if delay.isdigit() else 2**attempt, MAX_RETRY_DELAY))
            validate_response(response)
            return response.json()
        except requests.RequestException as error:
            raise MarketingCloudError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise MarketingCloudError(f"The server did not return valid JSON: {error}") from error

    def _search_rows(self, resource: str, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        # The audit trail uses the Marketing Cloud system time: UTC-6, without daylight saving time.
        zone = dt.timezone(dt.timedelta(hours=-6))
        results: list[SingleJson] = []
        params = {
            "startdate": start.astimezone(zone).strftime("%Y-%m-%dT%H:%M:%S"),
            "enddate": end.astimezone(zone).strftime("%Y-%m-%dT%H:%M:%S"),
            "$orderBy": "createdDate desc",
            "$pagesize": PAGE_SIZE,
            "$page": 1,
        }
        while len(results) < limit:
            rows = self._get(f"/data/v1/audit/{resource}", params).get("items") or []
            results.extend(rows)
            if len(rows) < PAGE_SIZE:
                break
            params["$page"] += 1
        return results[:limit]

    def search_security_events(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the security events between two dates."""
        return self._search_rows("securityEvents", start, end, limit)

    def search_audit_events(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit events between two dates."""
        return self._search_rows("auditEvents", start, end, limit)
