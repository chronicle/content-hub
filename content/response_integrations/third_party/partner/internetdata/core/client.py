"""Calls the InternetData API."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING
from urllib.parse import quote

import requests

from .constants import API_ROOT, TIMEOUT_SECONDS, USER_AGENT
from .exceptions import InternetDataAccountError, InternetDataError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

# The API is briefly busy and names a wait of a second or so. A longer one is a limit, and an action has little time.
LONGEST_WAIT_SECONDS: int = 5
TRIES: int = 4


class InternetDataClient:
    """The key goes in a header, never in the URL, where it would end up in logs."""

    def __init__(self, api_root: str, api_key: str, verify_ssl: bool) -> None:
        self.api_root: str = (api_root or API_ROOT).strip().rstrip("/")
        if not self.api_root.lower().startswith("https://"):
            raise InternetDataAccountError(
                "API Root has to start with https://, or your key would be sent in the clear."
            )
        self.session: requests.Session = requests.Session()
        self.session.verify = verify_ssl
        self.session.headers.update({
            "X-Api-Key": api_key.strip(),
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        })

    def close(self) -> None:
        self.session.close()

    def test_connectivity(self) -> None:
        """Checks the key against its entitlement, which spends no lookup."""
        self._get("api/v1/entitlement")

    def ip(self, address: str) -> SingleJson:
        return self._get(quote(address, safe=":"))

    def asn(self, number: str) -> SingleJson:
        return self._get(f"asn/{quote(number, safe='')}")

    def domain(self, name: str) -> SingleJson:
        return self._get(f"domain/{quote(name, safe='')}")

    def _get(self, path: str) -> SingleJson:
        response = self._send(path)
        try:
            body = response.json()
        except ValueError:
            body = None
        if response.status_code == 200 and isinstance(body, dict):
            return body
        raise _failure(response, body.get("error") if isinstance(body, dict) else None)

    def _send(self, path: str) -> requests.Response:
        """Sends the request, and again while the API is briefly busy."""
        for tries_left in reversed(range(TRIES)):
            try:
                response = self.session.get(f"{self.api_root}/{path}", timeout=TIMEOUT_SECONDS)
            except requests.RequestException as error:
                raise InternetDataAccountError(f"InternetData could not be reached: {error}") from error
            wait = response.headers.get("Retry-After", "")
            if response.status_code != 429 or not wait.isdigit() or int(wait) > LONGEST_WAIT_SECONDS or not tries_left:
                break
            time.sleep(int(wait))
        return response


def _failure(response: requests.Response, message: str | None) -> InternetDataError:
    """What an answer that is no lookup means, in words for whoever reads the action's output."""
    reason = message or "no reason given"
    if response.status_code == 401:
        return InternetDataAccountError(
            "InternetData rejected the API key. Check it in the integration's configuration."
        )
    if response.status_code == 403:
        # Always about the key or where it is used from: its allowed addresses, or what it may do.
        return InternetDataAccountError(f"InternetData refused this API key: {reason}")
    if response.status_code == 429:
        # The API names a wait on its limit per minute alone. A used-up quota has none.
        if response.headers.get("Retry-After"):
            return InternetDataAccountError(
                "This API key is over its rate limit at InternetData. Try again in a minute."
            )
        return InternetDataAccountError(
            "Your InternetData organization has used its quota. Lookups resume when the quota resets."
        )
    return InternetDataError(f"InternetData answered {response.status_code}: {reason}")
