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
from .exceptions import OdooError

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
        OdooError: The status code is an error.
    """
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        detail = response.text
        for secret in (params.api_key,):
            if secret:
                detail = detail.replace(secret, "***")
        raise OdooError(f"{error}: {detail[:MAX_ERROR_LENGTH]}") from error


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
    return {"Authorization": f"bearer {params.api_key}"}


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class OdooApiClient:
    def __init__(self, params: IntegrationParameters) -> None:
        self.params: IntegrationParameters = params
        self.api_root: str = params.api_root.rstrip("/")
        self.session: requests.Session = create_session(params)
        self.headers: dict[str, str] = get_headers(params)

    def _post(self, path: str, body: SingleJson) -> list[SingleJson]:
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
            raise OdooError(f"HTTP request failed: {error}") from error
        except ValueError as error:
            raise OdooError(f"The server did not return valid JSON: {error}") from error

    def _search(
        self,
        model: str,
        date_field: str,
        fields: list[str],
        conditions: list[list[object]],
        start: dt.datetime,
        end: dt.datetime,
        limit: int,
    ) -> list[SingleJson]:
        # Odoo keeps its dates in UTC, without an offset.
        first, last = (_iso(moment).replace("T", " ").rstrip("Z") for moment in (start, end))
        domain = [[date_field, ">=", first], [date_field, "<=", last], *conditions]
        results: list[SingleJson] = []
        while len(results) < limit:
            body = {
                "domain": domain,
                "fields": fields,
                "order": f"{date_field} desc, id desc",
                "limit": PAGE_SIZE,
                "offset": len(results),
            }
            rows = self._post(f"/json/2/{model}/search_read", body)
            results.extend(rows)
            if len(rows) < PAGE_SIZE:
                break
        return results[:limit]

    def search_user_sessions(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the user sessions between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        fields = [
            "user_id",
            "ip_address",
            "country",
            "city",
            "platform",
            "browser",
            "device_type",
            "first_activity",
            "last_activity",
            "revoked",
        ]
        return self._search("res.device.log", "last_activity", fields, [], start, end, limit)

    def search_record_changes(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the record changes between two dates.

        Args:
            start: Start of the period.
            end: End of the period.
            limit: Maximum number of records.

        Returns:
            The records, as the API gives them.
        """
        fields = [
            "create_date",
            "create_uid",
            "model",
            "res_id",
            "record_name",
            "message_type",
            "subtype_id",
            "tracking_value_ids",
        ]
        kinds = [["message_type", "in", ["notification", "auto_comment"]]]
        return self._search("mail.message", "create_date", fields, kinds, start, end, limit)
