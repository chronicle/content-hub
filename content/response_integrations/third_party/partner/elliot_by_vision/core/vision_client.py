"""Client for the Vision API: IP and domain profiles and Elliot triage."""

from __future__ import annotations

import json
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

import requests
from TIPCommon.base.utils import CreateSession
from TIPCommon.types import SingleJson

from .constants import (
    CONNECT_TIMEOUT_SECONDS,
    MAX_RESPONSE_BYTES,
    READ_TIMEOUT_SECONDS,
    TAXII_ACCEPT,
    TRIAGE_PLATFORM,
    TRIAGE_READ_TIMEOUT_SECONDS,
    USER_AGENT,
)

RATE_LIMIT_RETRIES = 6
RATE_LIMIT_DEFAULT_WAIT_SECONDS = 15
RATE_LIMIT_MAX_WAIT_SECONDS = 60


class VisionApiError(Exception):
    """The Vision API returned an error or an unreadable response."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class VisionAuthError(VisionApiError):
    """The API key was rejected."""


class VisionNotFoundError(VisionApiError):
    """Vision holds no profile for the requested value."""


@dataclass(slots=True)
class VisionClientConfig:
    """Vision API root, key and TLS setting."""

    api_root: str
    api_key: str
    verify_ssl: bool = True


class VisionClient:
    """Calls the Vision API with one session, an explicit timeout and TLS verification as configured."""

    def __init__(self, config: VisionClientConfig, sleep: Any = None) -> None:
        self._root = config.api_root.rstrip("/")
        self._verify_ssl = config.verify_ssl
        self._sleep = sleep if sleep is not None else time.sleep
        self._session: requests.Session = CreateSession.create_session()
        self._session.verify = config.verify_ssl
        self._headers = {"X-Api-Key": config.api_key, "Accept": "application/json", "User-Agent": USER_AGENT}

    # ---------------------------------------------------------------- profiles

    def test_connectivity(self) -> None:
        """Read the feed list: it needs a valid key and touches no customer data."""
        self._get_json("/taxii2/root/collections/", accept=TAXII_ACCEPT)

    def get_ip_profile(self, ip: str) -> SingleJson:
        """The Vision profile of an address."""
        return self._get_json(f"/ip/{urllib.parse.quote(ip.strip().lower(), safe='')}")

    def get_domain_profile(self, domain: str) -> SingleJson:
        """The Vision profile of a domain."""
        return self._get_json(f"/domain/{urllib.parse.quote(domain.strip().lower(), safe='')}")

    # ------------------------------------------------------------------ triage

    def triage(self, payload: SingleJson) -> SingleJson:
        """Send one case snapshot to Elliot. No retry: the server may have processed it."""
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        response = self._request(
            "POST",
            "/elliot/triage",
            params={"platform": TRIAGE_PLATFORM},
            data=body,
            headers={"Content-Type": "application/json"},
            read_timeout=TRIAGE_READ_TIMEOUT_SECONDS,
            retry_rate_limit=False,
        )
        return self._parse_json(response)

    def _get_json(self, path: str, accept: str | None = None, params: dict[str, Any] | None = None) -> SingleJson:
        headers = {"Accept": accept} if accept else None
        return self._parse_json(self._request("GET", path, params=params, headers=headers))

    def _request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        read_timeout: int = READ_TIMEOUT_SECONDS,
        retry_rate_limit: bool = True,
    ) -> requests.Response:
        attempts = RATE_LIMIT_RETRIES if retry_rate_limit else 1
        for attempt in range(attempts):
            try:
                response = self._session.request(
                    method,
                    f"{self._root}{path}",
                    params=params,
                    data=data,
                    headers={**self._headers, **(headers or {})},
                    timeout=(CONNECT_TIMEOUT_SECONDS, read_timeout),
                    verify=self._verify_ssl,
                    allow_redirects=False,
                )
            except requests.Timeout as e:
                raise VisionApiError(f"Vision API timed out on {method} {_safe_path(path)}") from e
            except requests.RequestException as e:
                raise VisionApiError(f"Vision API could not be reached on {method} {_safe_path(path)}") from e
            if response.status_code == 429 and attempt < attempts - 1:
                self._sleep(_retry_after(response))
                continue
            self._raise_for_status(response, method, path)
            return response
        raise VisionApiError(f"Vision API rate limit persisted on {method} {_safe_path(path)}", 429)

    @staticmethod
    def _raise_for_status(response: requests.Response, method: str, path: str) -> None:
        status = response.status_code
        if status < 300:
            return
        where = f"{method} {_safe_path(path)}"
        if status in (401, 403):
            raise VisionAuthError(f"Vision API rejected the API key (HTTP {status}) on {where}", status)
        if status == 404:
            raise VisionNotFoundError(f"Vision API has no record (HTTP 404) on {where}", status)
        raise VisionApiError(f"Vision API returned HTTP {status} on {where}", status)

    @staticmethod
    def _parse_json(response: requests.Response) -> SingleJson:
        raw = response.content or b""
        if len(raw) > MAX_RESPONSE_BYTES:
            raise VisionApiError("Vision API response exceeds the 5 MB limit")
        if not raw.strip():
            return {}
        try:
            body = json.loads(raw)
        except ValueError as e:
            raise VisionApiError("Vision API returned a response that is not JSON") from e
        if not isinstance(body, dict):
            raise VisionApiError("Vision API returned an unexpected JSON shape")
        return body


def _retry_after(response: requests.Response) -> float:
    value = (response.headers or {}).get("Retry-After", "")
    try:
        wait = float(value)
    except (TypeError, ValueError):
        wait = RATE_LIMIT_DEFAULT_WAIT_SECONDS
    return max(1.0, min(wait, RATE_LIMIT_MAX_WAIT_SECONDS))


def _safe_path(path: str) -> str:
    """The path without the looked-up value, so logs and messages carry no indicator or identity."""
    parts = path.split("/")
    if len(parts) > 2 and parts[1] in ("ip", "domain"):
        return f"/{parts[1]}/..."
    return path
