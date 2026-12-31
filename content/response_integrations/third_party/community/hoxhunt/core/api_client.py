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
from .exceptions import HoxhuntError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    access_token: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        HoxhuntError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (params.access_token,):
            if secret:
                detail = detail.replace(secret, "***")
        raise HoxhuntError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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
    return {"Authorization": f"Authtoken {params.access_token}"}


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class HoxhuntApiClient:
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
                    raise HoxhuntError(f"HTTP request failed: {error}") from error
            else:
                if response.status_code not in RETRY_STATUS_CODES or attempt == MAX_ATTEMPTS:
                    break
                delay = str(response.headers.get("Retry-After", ""))
            time.sleep(min(int(delay) if delay.isdigit() else 2**attempt, MAX_RETRY_DELAY))
        validate_response(response, self.params)
        try:
            return response.json() or {}
        except ValueError as error:
            raise HoxhuntError(f"The server did not return valid JSON: {error}") from error

    INCIDENT_FIELDS = (
        "_id humanReadableId createdAt updatedAt firstReportedAt lastReportedAt state severity"
        " policyName threatCount globalThreatCount hasSensitiveInformation webUiUrl"
        " socClassification escalation { escalatedAt reason }"
    )

    def search_incidents(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the incidents between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        query = (
            f"query {{ incidents(first: {min(limit, PAGE_SIZE)}, sort: updatedAt_ASC,"
            f' filter: {{updatedAt_gt: "{_iso(start)}"}}) {{ {self.INCIDENT_FIELDS} }} }}'
        )
        body = self._post("/graphql-external", {"query": query})
        incidents = (body.get("data") or {}).get("incidents")
        if incidents is None:
            raise HoxhuntError(f"The query was refused: {str(body.get('errors'))[:MAX_ERROR_LENGTH]}")
        return [i for i in incidents if (i.get("updatedAt") or "")[:19] <= _iso(end)[:19]]
