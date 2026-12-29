from __future__ import annotations

import dataclasses
import json
import time
import zoneinfo
from typing import TYPE_CHECKING

import requests
from TIPCommon.base.utils import CreateSession

from .constants import (
    ACCESS_FIELDS,
    ACTIVITY_FIELDS,
    MAX_ATTEMPTS,
    MAX_ERROR_LENGTH,
    MAX_RETRY_DELAY,
    PAGE_SIZE,
    REQUEST_TIMEOUT,
    RETRY_STATUS_CODES,
    VERSION_FIELDS,
)
from .exceptions import ERPNextError

if TYPE_CHECKING:
    import datetime as dt

    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class IntegrationParameters:
    api_root: str
    api_key: str
    api_secret: str
    site_time_zone: str
    verify_ssl: bool


def validate_response(response: requests.Response, params: IntegrationParameters) -> None:
    """Raise a readable error when the server refuses the request.

    Args:
        response: Answer of the server.
        params: Settings of the integration. Their secrets are masked in the error.

    Raises:
        ERPNextError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (params.api_key, params.api_secret):
            detail = detail.replace(secret, "***")
        raise ERPNextError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


def create_session(params: IntegrationParameters) -> requests.Session:
    session = CreateSession.create_session()
    session.verify = params.verify_ssl
    return session


def get_headers(params: IntegrationParameters) -> dict[str, str]:
    """Return the headers of an API call."""
    return {"Authorization": f"token {params.api_key}:{params.api_secret}"}


class ERPNextApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.params: IntegrationParameters = params
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(params)
        try:
            self.time_zone = zoneinfo.ZoneInfo(params.site_time_zone)
        except (zoneinfo.ZoneInfoNotFoundError, ValueError) as error:
            raise ERPNextError(f'"Site Time Zone" is not a known time zone: {params.site_time_zone}') from error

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
            raise ERPNextError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise ERPNextError(f"The server did not return valid JSON: {error}") from error

    def _site_time(self, moment: dt.datetime) -> str:
        return moment.astimezone(self.time_zone).strftime("%Y-%m-%d %H:%M:%S")

    def _list(
        self,
        doctype: str,
        fields: tuple[str, ...],
        start: dt.datetime,
        end: dt.datetime,
        limit: int,
    ) -> list[SingleJson]:
        """List the documents of a type, newest first."""
        results: list[SingleJson] = []
        while len(results) < limit:
            params = {
                "fields": json.dumps(fields),
                "filters": json.dumps([
                    ["creation", ">=", self._site_time(start)],
                    ["creation", "<=", self._site_time(end)],
                ]),
                "order_by": "creation desc, name desc",
                "limit_start": len(results),
                "limit_page_length": PAGE_SIZE,
            }
            rows = self._get(f"/api/resource/{doctype}", params).get("data") or []
            if not rows:
                break
            results.extend(rows)
        return results[:limit]

    def search_sign_ins(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the sign-in entries between two dates."""
        return self._list("Activity%20Log", ACTIVITY_FIELDS, start, end, limit)

    def search_document_changes(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the document changes between two dates."""
        return self._list("Version", VERSION_FIELDS, start, end, limit)

    def search_data_access(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the data access entries between two dates."""
        return self._list("Access%20Log", ACCESS_FIELDS, start, end, limit)
