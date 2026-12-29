from __future__ import annotations

import dataclasses
import time
from typing import TYPE_CHECKING
from urllib.parse import quote

import requests
from TIPCommon.base.utils import CreateSession

from .constants import (
    MAX_ATTEMPTS,
    MAX_RETRY_DELAY,
    REQUEST_TIMEOUT,
    RETRY_STATUS_CODES,
)
from .exceptions import PulumiCloudError

if TYPE_CHECKING:
    import datetime as dt

    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    organization: str
    access_token: str
    verify_ssl: bool


def validate_response(response: requests.Response) -> None:
    """Raise a readable error when the server refuses the request."""
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        raise PulumiCloudError(f"{error}") from error


def create_session(params: IntegrationParameters) -> requests.Session:
    session = CreateSession.create_session()
    session.verify = params.verify_ssl
    return session


def get_headers(params: IntegrationParameters) -> dict[str, str]:
    """Return the headers of an API call."""
    return {
        "Accept": "application/vnd.pulumi+8",
        "Authorization": f"token {params.access_token}",
    }


class PulumiCloudApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(params)
        self.organization: str = quote(params.organization, safe="")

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
            raise PulumiCloudError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise PulumiCloudError(f"The server did not return valid JSON: {error}") from error

    def search_audit_logs(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit log events between two dates."""
        results: list[SingleJson] = []
        path = f"/api/orgs/{self.organization}/auditlogs/v2"
        params = {"startTime": int(start.timestamp()), "endTime": int(end.timestamp())}
        while len(results) < limit:
            body = self._get(path, params)
            events = body.get("auditLogEvents") or []
            results.extend(events)
            if not events or not body.get("continuationToken"):
                break
            params["continuationToken"] = body["continuationToken"]
        return results[:limit]
