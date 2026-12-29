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
    PAGE_SIZE,
    REQUEST_TIMEOUT,
    RETRY_STATUS_CODES,
)
from .exceptions import MistralAIError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    admin_api_key: str
    verify_ssl: bool


def validate_response(response: requests.Response) -> None:
    """Raise a readable error when the server refuses the request."""
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        raise MistralAIError(f"{error}") from error


def create_session(params: IntegrationParameters) -> requests.Session:
    session = CreateSession.create_session()
    session.verify = params.verify_ssl
    return session


def get_headers(params: IntegrationParameters) -> dict[str, str]:
    """Return the headers of an API call."""
    return {"Authorization": f"Bearer {params.admin_api_key}"}


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class MistralAIApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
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
            validate_response(response)
            return response.json()
        except requests.RequestException as error:
            raise MistralAIError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise MistralAIError(f"The server did not return valid JSON: {error}") from error

    def search_audit_logs(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the audit log entries between two dates."""
        # The API has no cursor: each page ends where the previous one stopped, newest first.
        results: dict[int, SingleJson] = {}
        before = _iso(end)
        while len(results) < limit:
            params = {
                "after": _iso(start),
                "before": before,
                "sort": "descending",
                "limit": PAGE_SIZE,
            }
            entries = self._get("/v1/admin/audit-logs", params) or []
            known = len(results)
            results.update({entry["log_id"]: entry for entry in entries})
            if len(entries) < PAGE_SIZE or len(results) == known:
                break
            before = entries[-1]["created_at"]
        return list(results.values())[:limit]
