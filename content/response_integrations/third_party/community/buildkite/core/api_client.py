from __future__ import annotations

import dataclasses
import datetime as dt
import time
from typing import TYPE_CHECKING
from urllib.parse import quote, urlsplit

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
from .exceptions import BuildkiteError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    organization_slug: str
    api_token: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        BuildkiteError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (params.api_token,):
            if secret:
                detail = detail.replace(secret, "***")
        raise BuildkiteError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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
    return {"Authorization": f"Bearer {params.api_token}"}


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class BuildkiteApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.params: IntegrationParameters = params
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(params)
        self.organization: str = quote(params.organization_slug, safe="")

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
            validate_response(response, self.params)
            return response.json()
        except requests.RequestException as error:
            raise BuildkiteError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise BuildkiteError(f"The server did not return valid JSON: {error}") from error

    def search_audit_events(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit events between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        # The endpoint has no date filter: read the newest events first and stop at the start date.
        results: list[SingleJson] = []
        path = f"/v2/organizations/{self.organization}/audit_events"
        query = f"per_page={PAGE_SIZE}"
        while query and len(results) < limit:
            body = self._get(f"{path}?{query}")
            events = body.get("items") or []
            stamps = [(event.get("occurred_at") or "")[:19] + "Z" for event in events]
            results.extend(
                event for event, stamp in zip(events, stamps, strict=True) if _iso(start) <= stamp <= _iso(end)
            )
            if not events or min(stamps) < _iso(start):
                break
            # Keep only the query of the link: the token never goes to another host.
            query = urlsplit((body.get("links") or {}).get("next") or "").query
        return results[:limit]
