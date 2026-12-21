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

import ipaddress
import socket
from collections.abc import Mapping
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from urllib3.util import parse_url

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
MAX_REDIRECTS: int = 10
HTTP_SEE_OTHER: int = 303
POST_TO_GET_REDIRECT_CODES: frozenset[int] = frozenset({301, 302})
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
DEFAULT_HTTP_PORT: int = 80
DEFAULT_HTTPS_PORT: int = 443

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

NAT64_PREFIX: ipaddress.IPv6Network = ipaddress.ip_network("64:ff9b::/96")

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

    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and is_blocked_ip(str(ip_obj.ipv4_mapped)):
            return True
        if ip_obj.sixtofour is not None and is_blocked_ip(str(ip_obj.sixtofour)):
            return True
        if ip_obj.teredo is not None and any(
            is_blocked_ip(str(addr)) for addr in ip_obj.teredo
        ):
            return True
        if ip_obj in NAT64_PREFIX:
            embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            if is_blocked_ip(str(embedded_v4)):
                return True

    if (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
    ):
        return True

    return any(ip_obj in network for network in BLOCKED_IP_NETWORKS)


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

    if any(ch in url for ch in ("\r", "\n", "\t")):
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

    hostname = (parsed.hostname or "").rstrip(".").lower()
    urllib3_host = (parse_url(url).host or "").strip("[]").rstrip(".").lower()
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
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return

    for addr_info in addr_infos:
        resolved_ip = addr_info[4][0]
        if is_blocked_ip(resolved_ip):
            msg = f"Host '{hostname}' resolved to blocked IP address '{resolved_ip}'."
            raise ValueError(msg)


def sanitize_headers(headers: Mapping[str, Any] | None) -> dict[str, Any] | None:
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
    """Return canonical (scheme, host, port) tuple for cross-origin comparison."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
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


def _noop_auth(req: requests.PreparedRequest) -> requests.PreparedRequest:
    """No-op auth callable to suppress session.auth on cross-origin redirects."""
    return req


def _update_redirect_kwargs(
    status_code: int,
    current_method: str,
    current_url: str,
    next_url: str,
    current_kwargs: dict[str, Any],
) -> str:
    """Adjust HTTP method and request kwargs for a redirect hop."""
    current_kwargs.pop("params", None)

    if status_code == HTTP_SEE_OTHER or (
        status_code in POST_TO_GET_REDIRECT_CODES and current_method == "POST"
    ):
        current_method = "GET"
        current_kwargs.pop("data", None)
        current_kwargs.pop("json", None)
        if current_kwargs.get("headers"):
            current_kwargs["headers"] = {
                k: v
                for k, v in current_kwargs["headers"].items()
                if str(k).strip().lower() not in _BODY_HEADERS
            }

    if _url_origin(current_url) != _url_origin(next_url):
        current_kwargs["auth"] = _noop_auth
        current_kwargs.pop("cookies", None)
        hdrs: dict[str, Any] = {}
        if current_kwargs.get("headers"):
            hdrs = {
                k: v
                for k, v in current_kwargs["headers"].items()
                if str(k).strip().lower() not in _CROSS_ORIGIN_SENSITIVE_HEADERS
            }
        for sensitive in _CROSS_ORIGIN_SENSITIVE_HEADERS:
            hdrs[sensitive] = None
        current_kwargs["headers"] = hdrs

    return current_method


def send_safe_request(
    session: requests.Session,
    method: str,
    url: str,
    *,
    follow_redirects: bool = True,
    max_redirects: int = MAX_REDIRECTS,
    allowed_host: str | None = None,
    domain_mismatch_exc: type[Exception] | None = None,
    **request_kwargs: Any,
) -> requests.Response:
    """Execute an HTTP request with SSRF validation, header stripping, and safe redirects.

    Args:
        session: Active requests.Session object.
        method: HTTP verb (e.g. GET, POST).
        url: Initial request URL.
        follow_redirects: Whether to follow 3xx redirects after re-validation.
        max_redirects: Maximum number of redirect hops allowed.
        allowed_host: Optional host restriction enforced on initial URL and redirects.
        domain_mismatch_exc: Optional exception class raised on host mismatch.
        **request_kwargs: Additional keyword arguments passed to session.request.

    Returns:
        Final requests.Response object with populated redirect history.

    Raises:
        ValueError: If the initial URL or any redirect target is blocked.
        requests.TooManyRedirects: If redirects exceed max_redirects.
    """
    current_method = method.upper()
    current_url = url
    current_kwargs = dict(request_kwargs)
    if current_kwargs.get("headers") is not None:
        current_kwargs["headers"] = sanitize_headers(current_kwargs["headers"])

    history: list[requests.Response] = []

    for _ in range(max_redirects + 1):
        validate_url(current_url)

        if allowed_host is not None:
            current_host = (parse_url(current_url).host or "").strip("[]").rstrip(".").lower()
            normalized_allowed = allowed_host.strip("[]").rstrip(".").lower()
            if current_host != normalized_allowed:
                exc_cls = domain_mismatch_exc or ValueError
                raise exc_cls

        _strip_session_restricted_headers(session)

        call_kwargs = dict(current_kwargs)
        call_kwargs["allow_redirects"] = False
        response = session.request(
            method=current_method,
            url=current_url,
            **call_kwargs,
        )

        if (
            not follow_redirects
            or not isinstance(response, requests.Response)
            or response.status_code not in REDIRECT_STATUS_CODES
            or "location" not in response.headers
        ):
            if isinstance(response, requests.Response) and history:
                response.history = history
            return response

        if len(history) >= max_redirects:
            msg = f"Exceeded {max_redirects} redirects."
            raise requests.TooManyRedirects(msg, response=response)

        history.append(response)
        next_url = urljoin(current_url, response.headers["location"])
        current_method = _update_redirect_kwargs(
            response.status_code,
            current_method,
            current_url,
            next_url,
            current_kwargs,
        )
        current_url = next_url

    msg = f"Exceeded {max_redirects} redirects."
    raise requests.TooManyRedirects(msg)
