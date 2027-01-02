from __future__ import annotations

import base64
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
from .exceptions import MailRiskError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    api_key: str
    api_secret: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        MailRiskError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (
            params.api_key,
            params.api_secret,
        ):
            if secret:
                detail = detail.replace(secret, "***")
        raise MailRiskError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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
    credentials = base64.b64encode(f"{params.api_key}:{params.api_secret}".encode()).decode()
    return {"Authorization": f"Basic {credentials}", "Accept": "application/json"}


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class MailRiskApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.params: IntegrationParameters = params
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
            validate_response(response, self.params)
            return response.json()
        except requests.RequestException as error:
            raise MailRiskError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise MailRiskError(f"The server did not return valid JSON: {error}") from error

    def search_email_events(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the email events between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        # Pages follow the time of the last event. Two pages share its second, so events are kept by ID.
        events: dict[int, SingleJson] = {}
        since = start.astimezone(dt.timezone.utc)
        while len(events) < limit:
            params = {"from": _iso(since), "to": _iso(end), "enrich": "true", "direction": "asc", "limit": PAGE_SIZE}
            rows = self._get("/v1/events", params).get("data") or []
            events.update({row["event_id"]: row for row in rows})
            if len(rows) < PAGE_SIZE:
                break
            last = dt.datetime.fromisoformat(rows[-1]["created_at"])
            last = last if last.tzinfo else last.replace(tzinfo=dt.timezone.utc)
            since = max(last, since + dt.timedelta(seconds=1))
        return list(events.values())[:limit]
