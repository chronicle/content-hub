from __future__ import annotations

import dataclasses
import datetime as dt
import time
from typing import TYPE_CHECKING

import requests
from TIPCommon.base.utils import CreateSession

from .constants import (
    MAX_ATTEMPTS,
    MAX_RETRY_DELAY,
    REQUEST_TIMEOUT,
    RETRY_STATUS_CODES,
)
from .exceptions import NetBirdError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    access_token: str
    verify_ssl: bool


def validate_response(response: requests.Response) -> None:
    """Raise a readable error when the server refuses the request."""
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        raise NetBirdError(f"{error} {response.text[:300]}") from error


def create_session(params: IntegrationParameters) -> requests.Session:
    session = CreateSession.create_session()
    session.verify = params.verify_ssl
    session.headers["Authorization"] = f"Token {params.access_token}"
    return session


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class NetBirdApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)

    def _get(self, path: str, params: SingleJson | None = None) -> SingleJson:
        """GET with retries on rate limits and server errors."""
        for attempt in range(1, MAX_ATTEMPTS + 1):
            response = self.session.get(f"{self.api_root}{path}", params=params, timeout=REQUEST_TIMEOUT)
            if response.status_code not in RETRY_STATUS_CODES or attempt == MAX_ATTEMPTS:
                break
            delay = str(response.headers.get("Retry-After", ""))
            time.sleep(min(int(delay) if delay.isdigit() else 2**attempt, MAX_RETRY_DELAY))
        validate_response(response)
        return response.json()

    def search_audit_events(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit events between two dates."""
        # The endpoint has no filter: it returns the last 10,000 events.
        events = [
            event
            for event in self._get("/api/events/audit") or []
            if _iso(start) <= event["timestamp"][:19] + "Z" <= _iso(end)
        ]
        return sorted(events, key=lambda event: event["timestamp"], reverse=True)[:limit]
