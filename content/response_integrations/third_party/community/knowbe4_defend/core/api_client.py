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
from .exceptions import KnowBe4DefendError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    domain_name: str
    api_key: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        KnowBe4DefendError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (params.api_key,):
            if secret:
                detail = detail.replace(secret, "***")
        raise KnowBe4DefendError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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
    return {"X-API-KEY": params.api_key, "Accept": "application/json"}


class KnowBe4DefendApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.params: IntegrationParameters = params
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(params)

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
                    raise KnowBe4DefendError(f"HTTP request failed: {error}") from error
            else:
                if response.status_code not in RETRY_STATUS_CODES or attempt == MAX_ATTEMPTS:
                    break
                delay = str(response.headers.get("Retry-After", ""))
            time.sleep(min(int(delay) if delay.isdigit() else 2**attempt, MAX_RETRY_DELAY))
        validate_response(response, self.params)
        try:
            return response.json() or {}
        except ValueError as error:
            raise KnowBe4DefendError(f"The server did not return valid JSON: {error}") from error

    def _search_rows(self, path: str, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        # The Defend API expects UTC times without a zone.
        params = {
            "domain": self.params.domain_name,
            "startTime": start.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
            "endTime": end.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
            "pagingMode": "Offset",
            "offset": 0,
            "limit": PAGE_SIZE,
        }
        results: list[SingleJson] = []
        while len(results) < limit:
            body = self._get(path, params)
            rows = body.get("items") or []
            results.extend(rows)
            # "count" is the total number of results. It is optional: read until an empty page then.
            count = body.get("count")
            if not rows or (count is not None and len(results) >= count):
                break
            params["offset"] = len(results)
        return results[:limit]

    def search_email_events(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the email events between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        return self._search_rows("/V1/events", start, end, limit)

    def search_link_clicks(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the link clicks between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        return self._search_rows("/V1/events/linkClick", start, end, limit)

    def search_phishing_reports(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the phishing reports between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        return self._search_rows("/V1/report/phish", start, end, limit)
