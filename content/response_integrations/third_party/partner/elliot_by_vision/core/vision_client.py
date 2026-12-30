"""Client for the Vision API: IP and domain profiles and Elliot triage."""

from __future__ import annotations

import json
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field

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
from .exceptions import VisionApiError, VisionAuthError, VisionNotFoundError

RATE_LIMIT_RETRIES = 6
RATE_LIMIT_DEFAULT_WAIT_SECONDS = 15
RATE_LIMIT_MAX_WAIT_SECONDS = 60


@dataclass(slots=True)
class VisionClientConfig:
    """Vision API root, key and TLS setting."""

    api_root: str
    api_key: str
    verify_ssl: bool = True


@dataclass(frozen=True, slots=True)
class _Request:
    """One Vision API call: what is sent and how long to wait for the answer."""

    method: str
    path: str
    params: SingleJson | None = None
    data: bytes | None = None
    headers: dict[str, str] = field(default_factory=dict)
    read_timeout: int = READ_TIMEOUT_SECONDS

    @property
    def where(self) -> str:
        return f"{self.method} {_safe_path(self.path)}"


class VisionClient:
    """Calls the Vision API with one session, an explicit timeout and TLS verification as configured."""

    def __init__(self, config: VisionClientConfig, sleep: Callable[[float], None] | None = None) -> None:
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
        request = _Request(
            "POST",
            "/elliot/triage",
            params={"platform": TRIAGE_PLATFORM},
            data=body,
            headers={"Content-Type": "application/json"},
            read_timeout=TRIAGE_READ_TIMEOUT_SECONDS,
        )
        return self._send(request)

    def _get_json(self, path: str, accept: str | None = None) -> SingleJson:
        headers = {"Accept": accept} if accept else {}
        return self._send_with_retry(_Request("GET", path, headers=headers))

    def _send_with_retry(self, request: _Request) -> SingleJson:
        """Send a read-only call, waiting and retrying while the API answers HTTP 429."""
        for _ in range(RATE_LIMIT_RETRIES - 1):
            try:
                return self._send(request)
            except _RateLimitedError as e:
                self._sleep(e.wait_seconds)
        try:
            return self._send(request)
        except _RateLimitedError as e:
            raise VisionApiError(f"Vision API rate limit persisted on {request.where}", 429) from e

    def _send(self, request: _Request) -> SingleJson:
        """Send one call and read its JSON body, without buffering more than the response size limit."""
        try:
            with self._session.request(
                request.method,
                f"{self._root}{request.path}",
                params=request.params,
                data=request.data,
                headers={**self._headers, **request.headers},
                timeout=(CONNECT_TIMEOUT_SECONDS, request.read_timeout),
                verify=self._verify_ssl,
                allow_redirects=False,
                stream=True,
            ) as response:
                _raise_for_status(response, request)
                raw = _read_capped(response)
        except requests.Timeout as e:
            raise VisionApiError(f"Vision API timed out on {request.where}") from e
        except requests.RequestException as e:
            raise VisionApiError(f"Vision API could not be reached on {request.where}") from e
        return _parse_json(raw)


class _RateLimitedError(VisionApiError):
    """HTTP 429, with the wait the API asked for."""

    def __init__(self, message: str, wait_seconds: float) -> None:
        super().__init__(message, 429)
        self.wait_seconds = wait_seconds


def _raise_for_status(response: requests.Response, request: _Request) -> None:
    status = response.status_code
    if status < 300:
        return
    where = request.where
    if status == 429:
        raise _RateLimitedError(f"Vision API rate limited (HTTP 429) on {where}", _retry_after(response))
    if status in (401, 403):
        raise VisionAuthError(f"Vision API rejected the API key (HTTP {status}) on {where}", status)
    if status == 404:
        raise VisionNotFoundError(f"Vision API has no record (HTTP 404) on {where}", status)
    raise VisionApiError(f"Vision API returned HTTP {status} on {where}", status)


def _read_capped(response: requests.Response) -> bytes:
    """Read the body in chunks and stop as soon as it passes MAX_RESPONSE_BYTES."""
    raw = bytearray()
    for chunk in response.iter_content(chunk_size=64 * 1024):
        raw.extend(chunk)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise VisionApiError("Vision API response exceeds the 5 MB limit")
    return bytes(raw)


def _parse_json(raw: bytes) -> SingleJson:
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
