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
from .exceptions import FilewallError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    api_key: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        FilewallError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (params.api_key,):
            if secret:
                detail = detail.replace(secret, "***")
        raise FilewallError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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


def get_headers(params: IntegrationParameters) -> dict[str, str]:
    """Build the headers of an API call.

    Args:
        params: Settings of the integration.

    Returns:
        The headers that authenticate the call.
    """
    return {"Authorization": f"token {params.api_key}", "Accept": "application/json"}


class FilewallApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.params: IntegrationParameters = params
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(params)

    def _get(self, path: str, params: SingleJson | None = None) -> list[SingleJson]:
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
            validate_response(response, self.params)
            return response.json()
        except requests.RequestException as error:
            raise FilewallError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise FilewallError(f"The server did not return valid JSON: {error}") from error

    def _search_rows(self, platform: str, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        params = {
            "platform": platform,
            "startTime": start.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "endTime": end.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "page": 1,
            "pageSize": PAGE_SIZE,
        }
        results: list[SingleJson] = []
        while len(results) < limit:
            rows = self._get("/api/v1/logs", params)
            results.extend(rows)
            if len(rows) < PAGE_SIZE:
                break
            params["page"] += 1
        return results[:limit]

    def search_exchange_logs(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the email logs between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        return self._search_rows("exchange", start, end, limit)

    def search_sharepoint_logs(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the SharePoint file logs between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        return self._search_rows("sharepoint", start, end, limit)

    def search_onedrive_logs(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the OneDrive file logs between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        return self._search_rows("onedrive", start, end, limit)

    def search_teams_logs(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the Teams file logs between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        return self._search_rows("teams", start, end, limit)
