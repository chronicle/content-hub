# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

import dataclasses
import ipaddress
import socket
from collections.abc import Mapping
from typing import TypeVar
from urllib.parse import urljoin, urlparse

import requests
from urllib3.util import parse_url

_V = TypeVar("_V")

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
MAX_REDIRECTS: int = 10
DEFAULT_REQUEST_TIMEOUT: int = 120
HTTP_SEE_OTHER: int = 303
POST_TO_GET_REDIRECT_CODES: frozenset[int] = frozenset({301, 302})
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
DEFAULT_HTTP_PORT: int = 80
DEFAULT_HTTPS_PORT: int = 443
_ASCII_CONTROL_LIMIT: int = 0x20
_ASCII_DEL: int = 0x7F

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "metadata.azure.internal",
    }
)
BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".metadata.google.internal",
    ".metadata.goog",
    ".internal.cloudapp.net",
)

_EMBEDDED_IPV4_PREFIXES: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("::ffff:0:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)

BLOCKED_IP_NETWORKS: tuple[
    ipaddress.IPv4Network | ipaddress.IPv6Network, ...
] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

RESTRICTED_HEADERS: frozenset[str] = frozenset(
    {
        "metadata-flavor",
        "x-google-metadata-request",
        "x-aws-ec2-metadata-token",
        "x-aws-ec2-metadata-token-ttl-seconds",
        "metadata",
    }
)

_BODY_HEADERS: frozenset[str] = frozenset({"content-length", "content-type"})
_CROSS_ORIGIN_SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
    }
)
_DEFAULT_SESSION_HEADERS: frozenset[str] = frozenset(
    {
        "user-agent",
        "accept-encoding",
        "accept",
        "connection",
    }
)


@dataclasses.dataclass(frozen=True, slots=True)
class RequestPolicy:
    """Redirect and host-restriction policy for safe HTTP requests."""

    follow_redirects: bool = True
    max_redirects: int = MAX_REDIRECTS
    allowed_host: str | None = None
    domain_mismatch_exc: type[Exception] | None = None


@dataclasses.dataclass(frozen=True, slots=True)
class _RedirectHop:
    """Metadata describing a single HTTP redirect hop."""

    status_code: int
    method: str
    current_url: str
    next_url: str


def normalize_host(host: str | None) -> str:
    """Normalize a hostname by stripping IPv6 brackets, trailing dots, and casing.

    Args:
        host: Raw hostname string or None.

    Returns:
        Normalized lowercase hostname string, or empty string if None.

    """
    return (host or "").strip("[]").rstrip(".").lower()


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard or legacy (decimal/octal/hex/short) IP literals.

    Args:
        host: Hostname or IP literal string.

    Returns:
        Parsed IP address object, or None if not an IP literal.

    """
    clean_host = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(clean_host)
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(clean_host)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def _extract_embedded_ipv4s(
    ip_obj: ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address]:
    """Extract embedded IPv4 addresses from mapped, 6to4, Teredo, SIIT, or NAT64 IPv6.

    Args:
        ip_obj: IPv6Address to inspect.

    Returns:
        List of any embedded IPv4Address objects.

    """
    embedded: list[ipaddress.IPv4Address] = []
    if ip_obj.ipv4_mapped is not None:
        embedded.append(ip_obj.ipv4_mapped)
    if ip_obj.sixtofour is not None:
        embedded.append(ip_obj.sixtofour)
    if ip_obj.teredo is not None:
        embedded.extend(ip_obj.teredo)
    if any(ip_obj in prefix for prefix in _EMBEDDED_IPV4_PREFIXES):
        embedded.append(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))
    return embedded


def is_blocked_ip(ip_str: str) -> bool:
    """Check whether an IP falls in a blocked metadata/loopback/link-local range.

    RFC 1918 private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) are
    intentionally preserved for Remote Agent on-premises connectivity.

    Args:
        ip_str: IP address string to evaluate.

    Returns:
        True if the IP address is blocked, False otherwise.

    """
    ip_obj = _try_parse_ip(ip_str)
    if ip_obj is None:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and any(
        is_blocked_ip(str(addr)) for addr in _extract_embedded_ipv4s(ip_obj)
    ):
        return True

    return (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or any(ip_obj in network for network in BLOCKED_IP_NETWORKS)
    )


def _validate_resolved_ips(hostname: str, port: int) -> None:
    """Resolve hostname via DNS and reject any blocked IP addresses.

    Args:
        hostname: Canonical lowercase hostname.
        port: Target port number.

    Raises:
        ValueError: If any resolved IP address is blocked.

    """
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return

    for addr_info in addr_infos:
        resolved_ip = addr_info[4][0]
        if is_blocked_ip(resolved_ip):
            msg = f"Host '{hostname}' resolved to blocked IP address '{resolved_ip}'."
            raise ValueError(msg)


def validate_url(url: str) -> None:
    """Validate URL scheme, hostname, and resolved IP addresses against SSRF targets.

    Args:
        url: Target URL string to validate.

    Raises:
        ValueError: If the URL scheme, hostname, or any resolved IP is disallowed.

    """
    if not url or not isinstance(url, str):
        msg = "URL must be a non-empty string."
        raise ValueError(msg)

    if any(ord(ch) < _ASCII_CONTROL_LIMIT or ord(ch) == _ASCII_DEL for ch in url):
        msg = "URL must not contain control or whitespace characters."
        raise ValueError(msg)

    parsed = urlparse(url)
    if "\\" in parsed.netloc:
        msg = "URL authority must not contain backslashes."
        raise ValueError(msg)

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        msg = f"Unsupported URL scheme '{scheme}'. Only http and https are allowed."
        raise ValueError(msg)

    hostname = normalize_host(parsed.hostname)
    urllib3_host = normalize_host(parse_url(url).host)
    if not hostname or not urllib3_host or hostname != urllib3_host:
        msg = "URL must contain a valid unambiguous hostname."
        raise ValueError(msg)

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_HOSTNAME_SUFFIXES):
        msg = f"Access to blocked host '{hostname}' is not allowed."
        raise ValueError(msg)

    parsed_ip = _try_parse_ip(hostname)
    if parsed_ip is not None:
        if is_blocked_ip(str(parsed_ip)):
            msg = f"Access to blocked IP address '{parsed_ip}' is not allowed."
            raise ValueError(msg)
        return

    port = parsed.port or (
        DEFAULT_HTTPS_PORT if scheme == "https" else DEFAULT_HTTP_PORT
    )
    _validate_resolved_ips(hostname, port)


def sanitize_headers(headers: Mapping[str, _V] | None) -> dict[str, _V] | None:
    """Return a copy of headers with cloud identity/metadata headers removed.

    Args:
        headers: Optional mapping of HTTP request headers.

    Returns:
        Sanitized header dictionary, or None if input was None.

    """
    if headers is None:
        return None
    return {
        key: value
        for key, value in headers.items()
        if str(key).strip().lower() not in RESTRICTED_HEADERS
    }


def is_restricted_header(header_name: str | None) -> bool:
    """Return True if the given header name is a restricted cloud metadata header.

    Args:
        header_name: HTTP header name to check.

    Returns:
        True if restricted, False otherwise.

    """
    if not header_name:
        return False
    return str(header_name).strip().lower() in RESTRICTED_HEADERS


def _url_origin(url: str) -> tuple[str, str, int]:
    """Return canonical (scheme, host, port) tuple for cross-origin comparison.

    Args:
        url: URL to extract origin from.

    Returns:
        Tuple of (scheme, host, port).

    """
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = normalize_host(parsed.hostname)
    port = parsed.port or (
        DEFAULT_HTTPS_PORT if scheme == "https" else DEFAULT_HTTP_PORT
    )
    return (scheme, host, port)


def _strip_session_restricted_headers(session: requests.Session) -> None:
    """Remove restricted cloud metadata headers from a requests.Session."""
    if hasattr(session, "headers") and isinstance(session.headers, Mapping):
        for hdr in list(session.headers.keys()):
            if str(hdr).strip().lower() in RESTRICTED_HEADERS:
                del session.headers[hdr]


def _get_session_custom_headers(session: requests.Session) -> frozenset[str]:
    """Return lowercase names of non-default headers stored on a requests.Session.

    Args:
        session: Active requests.Session object.

    Returns:
        Frozenset of lowercase custom session header names.

    """
    if not hasattr(session, "headers") or not isinstance(session.headers, Mapping):
        return frozenset()
    return frozenset(
        str(hdr).strip().lower()
        for hdr in session.headers
        if str(hdr).strip().lower() not in _DEFAULT_SESSION_HEADERS
    )


def _noop_auth(req: requests.PreparedRequest) -> requests.PreparedRequest:
    """No-op auth callable to suppress session.auth on cross-origin redirects.

    Args:
        req: Prepared HTTP request object.

    Returns:
        Unmodified prepared HTTP request object.

    """
    return req


def _build_redirect_hop(
    hop: _RedirectHop,
    current_kwargs: dict[str, object],
    extra_sensitive_headers: frozenset[str],
) -> tuple[str, dict[str, object]]:
    """Compute the HTTP method and request kwargs for a redirect hop without mutation.

    Args:
        hop: Metadata describing the redirect transition.
        current_kwargs: Request keyword arguments from the previous hop.
        extra_sensitive_headers: Additional session header names to mask cross-origin.

    Returns:
        Tuple of (next_method, next_kwargs).

    """
    next_method = hop.method
    next_kwargs: dict[str, object] = dict(current_kwargs)
    next_kwargs.pop("params", None)

    raw_headers = next_kwargs.get("headers")
    hdrs: dict[str, object] = (
        dict(raw_headers) if isinstance(raw_headers, Mapping) else {}
    )

    if (hop.status_code == HTTP_SEE_OTHER and next_method != "HEAD") or (
        hop.status_code in POST_TO_GET_REDIRECT_CODES and next_method == "POST"
    ):
        next_method = "GET"
        next_kwargs.pop("data", None)
        next_kwargs.pop("json", None)
        hdrs = {
            k: v
            for k, v in hdrs.items()
            if str(k).strip().lower() not in _BODY_HEADERS
        }

    if _url_origin(hop.current_url) != _url_origin(hop.next_url):
        next_kwargs["auth"] = _noop_auth
        next_kwargs.pop("cookies", None)
        sensitive_all = _CROSS_ORIGIN_SENSITIVE_HEADERS | extra_sensitive_headers
        hdrs = {
            k: v
            for k, v in hdrs.items()
            if str(k).strip().lower() not in sensitive_all
        }
        for sensitive in sensitive_all:
            hdrs[sensitive] = None

    if hdrs or raw_headers is not None:
        next_kwargs["headers"] = hdrs

    return next_method, next_kwargs


def _check_allowed_host(url: str, policy: RequestPolicy) -> None:
    """Enforce optional host restriction against the target URL.

    Args:
        url: Target URL to check.
        policy: Active RequestPolicy containing optional allowed_host.

    """
    if policy.allowed_host is None:
        return
    current_host = normalize_host(parse_url(url).host)
    normalized_allowed = normalize_host(policy.allowed_host)
    if current_host != normalized_allowed:
        exc_cls = policy.domain_mismatch_exc or ValueError
        raise exc_cls


def _prepare_initial_kwargs(request_kwargs: dict[str, object]) -> dict[str, object]:
    """Validate and sanitize initial request kwargs before sending.

    Args:
        request_kwargs: Raw keyword arguments passed to send_safe_request.

    Returns:
        Sanitized copy of request keyword arguments.

    Raises:
        ValueError: If headers is provided and is not a mapping.

    """
    prepared: dict[str, object] = dict(request_kwargs)
    raw_headers = prepared.get("headers")
    if raw_headers is not None:
        if not isinstance(raw_headers, Mapping):
            msg = "Headers must be a mapping."
            raise ValueError(msg)
        prepared["headers"] = sanitize_headers(raw_headers)
    if prepared.get("timeout") is None:
        prepared["timeout"] = DEFAULT_REQUEST_TIMEOUT
    return prepared


def send_safe_request(
    method: str,
    url: str,
    *,
    session: requests.Session | None = None,
    policy: RequestPolicy | None = None,
    **request_kwargs: object,
) -> requests.Response:
    """Execute an HTTP request with SSRF validation, header stripping, and safe redirects.

    Args:
        method: HTTP verb (e.g. GET, POST).
        url: Initial request URL.
        session: Optional existing requests.Session.
        policy: Optional RequestPolicy controlling redirects and host restrictions.
        **request_kwargs: Additional keyword arguments passed to session.request.

    Returns:
        Final requests.Response object with populated redirect history.

    Raises:
        requests.TooManyRedirects: If redirects exceed policy.max_redirects.

    """
    active_policy = policy if policy is not None else RequestPolicy()
    current_method = method.upper()
    current_url = url
    current_kwargs = _prepare_initial_kwargs(request_kwargs)

    owns_session = session is None
    active_session = session if session is not None else requests.Session()
    history: list[requests.Response] = []

    try:
        for _ in range(active_policy.max_redirects + 1):
            validate_url(current_url)
            _check_allowed_host(current_url, active_policy)
            _strip_session_restricted_headers(active_session)

            call_kwargs = dict(current_kwargs)
            call_kwargs["allow_redirects"] = False
            response = active_session.request(
                method=current_method,
                url=current_url,
                **call_kwargs,
            )

            location = (
                str(response.headers.get("location", "")).strip()
                if isinstance(response, requests.Response)
                else ""
            )
            if (
                not active_policy.follow_redirects
                or not isinstance(response, requests.Response)
                or response.status_code not in REDIRECT_STATUS_CODES
                or not location
            ):
                if isinstance(response, requests.Response) and history:
                    response.history = history
                return response

            if len(history) >= active_policy.max_redirects:
                msg = f"Exceeded {active_policy.max_redirects} redirects."
                raise requests.TooManyRedirects(msg, response=response)

            history.append(response)
            next_url = urljoin(current_url, location)
            current_method, current_kwargs = _build_redirect_hop(
                _RedirectHop(
                    status_code=response.status_code,
                    method=current_method,
                    current_url=current_url,
                    next_url=next_url,
                ),
                current_kwargs,
                _get_session_custom_headers(active_session),
            )
            current_url = next_url

        msg = f"Exceeded {active_policy.max_redirects} redirects."
        raise requests.TooManyRedirects(msg)
    finally:
        if owns_session:
            active_session.close()
