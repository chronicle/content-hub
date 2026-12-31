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
from .exceptions import LinearError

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
        LinearError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (params.api_key,):
            if secret:
                detail = detail.replace(secret, "***")
        raise LinearError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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
    return {"Authorization": params.api_key}


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class LinearApiClient:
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
                    raise LinearError(f"HTTP request failed: {error}") from error
            else:
                if response.status_code not in RETRY_STATUS_CODES or attempt == MAX_ATTEMPTS:
                    break
                delay = str(response.headers.get("Retry-After", ""))
            time.sleep(min(int(delay) if delay.isdigit() else 2**attempt, MAX_RETRY_DELAY))
        validate_response(response, self.params)
        try:
            return response.json() or {}
        except ValueError as error:
            raise LinearError(f"The server did not return valid JSON: {error}") from error

    AUDIT_QUERY = """
query ($first: Int, $after: String, $filter: AuditEntryFilter) {
  auditEntries(first: $first, after: $after, filter: $filter) {
    nodes {
      id type createdAt ip countryCode actorId actor { name email } metadata requestInformation
    }
    pageInfo { hasNextPage endCursor }
  }
}"""

    def search_audit_log(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit entries between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        results: list[SingleJson] = []
        variables = {
            "first": PAGE_SIZE,
            "after": None,
            "filter": {"createdAt": {"gte": _iso(start), "lte": _iso(end)}},
        }
        while len(results) < limit:
            body = self._post("/graphql", {"query": self.AUDIT_QUERY, "variables": variables})
            page = (body.get("data") or {}).get("auditEntries")
            if page is None:
                raise LinearError(f"The query was refused: {str(body.get('errors'))[:MAX_ERROR_LENGTH]}")
            results.extend(page.get("nodes") or [])
            page_info = page.get("pageInfo") or {}
            if not page_info.get("hasNextPage"):
                break
            variables["after"] = page_info["endCursor"]
        return results[:limit]
