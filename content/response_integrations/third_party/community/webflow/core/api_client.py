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
from .exceptions import WebflowError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    workspace_id: str
    workspace_api_token: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        WebflowError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (params.workspace_api_token,):
            if secret:
                detail = detail.replace(secret, "***")
        raise WebflowError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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
    return {"Authorization": f"Bearer {params.workspace_api_token}"}


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class WebflowApiClient:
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
                    raise WebflowError(f"HTTP request failed: {error}") from error
            else:
                if response.status_code not in RETRY_STATUS_CODES or attempt == MAX_ATTEMPTS:
                    break
                delay = str(response.headers.get("Retry-After", ""))
            time.sleep(min(int(delay) if delay.isdigit() else 2**attempt, MAX_RETRY_DELAY))
        validate_response(response, self.params)
        try:
            return response.json() or {}
        except ValueError as error:
            raise WebflowError(f"The server did not return valid JSON: {error}") from error

    def search_audit_logs(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit events between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        results: list[SingleJson] = []
        path = f"/v2/workspaces/{quote(self.params.workspace_id, safe='')}/audit_logs"
        params = {
            "from": _iso(start),
            "to": _iso(end),
            "sortOrder": "desc",
            "limit": PAGE_SIZE,
            "offset": 0,
        }
        while len(results) < limit:
            body = self._get(path, params)
            events = body.get("items") or []
            results.extend(events)
            params["offset"] += len(events)
            if not events or params["offset"] >= (body.get("pagination") or {}).get("total", 0):
                break
        return results[:limit]
