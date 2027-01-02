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
from .exceptions import DropboxError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    app_key: str
    app_secret: str
    refresh_token: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        DropboxError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (
            params.app_secret,
            params.refresh_token,
        ):
            if secret:
                detail = detail.replace(secret, "***")
        raise DropboxError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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


def get_headers(session: requests.Session, params: IntegrationParameters) -> dict[str, str]:
    """Build the headers of an API call.

    Args:
        session: HTTP session used to get the access token.
        params: Settings of the integration.

    Returns:
        The headers that authenticate the call.

    Raises:
        DropboxError: The access token was refused.
    """
    try:
        response = session.post(
            f"{params.api_root.rstrip('/')}/oauth2/token",
            data={"grant_type": "refresh_token", "refresh_token": params.refresh_token},
            auth=(params.app_key, params.app_secret),
            timeout=REQUEST_TIMEOUT,
        )
        validate_response(response, params)
        return {"Authorization": f"Bearer {response.json()['access_token']}"}
    except (requests.RequestException, ValueError, KeyError) as error:
        raise DropboxError(f"Failed to get an access token: {error!r}") from error


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DropboxApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.params: IntegrationParameters = params
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(self.session, params)

    def _post(self, path: str, body: SingleJson) -> SingleJson:
        """POST with retries on rate limits and server errors."""
        try:
            for attempt in range(1, MAX_ATTEMPTS + 1):
                response = self.session.post(
                    f"{self.api_root}{path}",
                    json=body,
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
            raise DropboxError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise DropboxError(f"The server did not return valid JSON: {error}") from error

    def search_team_events(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the team events between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        path = "/2/team_log/get_events"
        body = {
            "limit": PAGE_SIZE,
            "time": {"start_time": _iso(start), "end_time": _iso(end)},
        }
        results: list[SingleJson] = []
        while len(results) < limit:
            page = self._post(path, body)
            results.extend(page.get("events") or [])
            # A page can be empty while more events follow.
            if not page.get("has_more"):
                break
            path, body = "/2/team_log/get_events/continue", {"cursor": page["cursor"]}
        return results[:limit]
