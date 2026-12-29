from __future__ import annotations

import dataclasses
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
from .exceptions import FusionAuthError

if TYPE_CHECKING:
    import datetime as dt

    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    api_key: str
    verify_ssl: bool


def validate_response(response: requests.Response) -> None:
    """Raise a readable error when the server refuses the request."""
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        raise FusionAuthError(f"{error}") from error


def create_session(params: IntegrationParameters) -> requests.Session:
    session = CreateSession.create_session()
    session.verify = params.verify_ssl
    return session


def get_headers(params: IntegrationParameters) -> dict[str, str]:
    """Return the headers of an API call."""
    return {"Authorization": params.api_key}


def _ms(moment: dt.datetime) -> int:
    return int(moment.timestamp() * 1000)


class FusionAuthApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(params)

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
            raise FusionAuthError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise FusionAuthError(f"The server did not return valid JSON: {error}") from error

    def _search_rows(self, path: str, key: str, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        results: list[SingleJson] = []
        while len(results) < limit:
            params = {
                "start": _ms(start),
                "end": _ms(end),
                "startRow": len(results),
                "numberOfResults": PAGE_SIZE,
            }
            rows = self._get(path, params).get(key) or []
            results.extend(rows)
            if len(rows) < PAGE_SIZE:
                break
        return results[:limit]

    def search_login_records(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the login records between two dates."""
        return self._search_rows("/api/system/login-record/search", "logins", start, end, limit)

    def search_audit_log(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit log entries between two dates."""
        return self._search_rows("/api/system/audit-log/search", "auditLogs", start, end, limit)
