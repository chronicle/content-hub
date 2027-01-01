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
from .exceptions import OnePasswordError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    bearer_token: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        OnePasswordError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (params.bearer_token,):
            if secret:
                detail = detail.replace(secret, "***")
        raise OnePasswordError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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
    return {"Authorization": f"Bearer {params.bearer_token}"}


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class OnePasswordApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.params: IntegrationParameters = params
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(params)

    def _post(self, path: str, body: SingleJson) -> SingleJson:
        """POST with retries on rate limits, server errors and lost connections."""
        for attempt in range(1, MAX_ATTEMPTS + 1):
            delay = ""
            try:
                response = self.session.post(
                    f"{self.api_root}{path}",
                    json=body,
                    headers=self.headers,
                    timeout=REQUEST_TIMEOUT,
                )
            except requests.RequestException as error:
                if attempt == MAX_ATTEMPTS:
                    raise OnePasswordError(f"HTTP request failed: {error}") from error
            else:
                if response.status_code not in RETRY_STATUS_CODES or attempt == MAX_ATTEMPTS:
                    break
                delay = str(response.headers.get("Retry-After", ""))
            time.sleep(min(int(delay) if delay.isdigit() else 2**attempt, MAX_RETRY_DELAY))
        validate_response(response, self.params)
        try:
            return response.json() or {}
        except ValueError as error:
            raise OnePasswordError(f"The server did not return valid JSON: {error}") from error

    def _search_rows(self, path: str, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        results: list[SingleJson] = []
        body = {"limit": min(limit, PAGE_SIZE), "start_time": _iso(start), "end_time": _iso(end)}
        while len(results) < limit:
            page = self._post(path, body)
            results.extend(page.get("items") or [])
            if not page.get("has_more") or not page.get("cursor"):
                break
            # The next pages accept only the cursor.
            body = {"cursor": page["cursor"]}
        return results[:limit]

    def search_sign_in_attempts(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the sign-in attempts between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        return self._search_rows("/api/v2/signinattempts", start, end, limit)

    def search_item_usages(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the item usages between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        return self._search_rows("/api/v2/itemusages", start, end, limit)

    def search_audit_events(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit events between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        return self._search_rows("/api/v2/auditevents", start, end, limit)
