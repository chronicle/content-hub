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

"""Unit and ReDoS regression tests for ``UtilsManager`` validation functions."""

from __future__ import annotations

import time

import pytest

from exchange_extension_pack.core.UtilsManager import (
    validate_domain,
    validate_email_address,
)

_MAX_REDOS_LATENCY_SECONDS = 0.01
_MAX_STRESS_LATENCY_SECONDS = 0.05


@pytest.mark.parametrize(
    "email",
    [
        "user@example.com",
        "first.last+tag_1-2@sub-domain.example.co.uk",
        "USER_123@EXAMPLE-CORP.ORG",
        "a@b.io",
        "user@123.example.com",
        "user@a.b.c.d.example.net",
        "user@xn--nxasmq6b.com",
        "user.name-01+filter@mail-01.dept.example.org",
    ],
)
def test_validate_email_address_accepts_valid_inputs(email: str) -> None:
    """Verifies that well-formed email addresses match ``EMAIL_REGEX``."""
    assert validate_email_address(email) is not None


@pytest.mark.parametrize(
    "email",
    [
        "",
        "not-an-email",
        "user@",
        "@example.com",
        "user@localhost",
        "user@example.c",
        "user@example..com",
        "user@.example.com",
        "user@example.com.",
        "user@example.com extra",
        "user name@example.com",
        "user@@example.com",
        "user@sub..example.com",
    ],
)
def test_validate_email_address_rejects_invalid_inputs(email: str) -> None:
    """Verifies that malformed email addresses fail ``EMAIL_REGEX`` validation."""
    assert validate_email_address(email) is None


@pytest.mark.parametrize(
    "domain",
    [
        "example.com",
        "sub.domain.example.co.uk",
        "my-domain-123.org",
        "EXAMPLE.COM",
        "a.b.c.d.io",
        "123.example.net",
        "xn--d1acufc.xn--p1ai",
        "mail_relay.internal.example.org",
    ],
)
def test_validate_domain_accepts_valid_inputs(domain: str) -> None:
    """Verifies that well-formed domains match ``DOMAIN_REGEX``."""
    assert validate_domain(domain) is not None


@pytest.mark.parametrize(
    "domain",
    [
        "",
        "localhost",
        "example.c",
        ".example.com",
        "example..com",
        "example.com.",
        "https://example.com",
        "user@example.com",
        "example.com extra",
        "sub..example.com",
        "-.-..com",
    ],
)
def test_validate_domain_rejects_invalid_inputs(domain: str) -> None:
    """Verifies that malformed domains fail ``DOMAIN_REGEX`` validation."""
    assert validate_domain(domain) is None


def test_validate_email_address_prevents_redos_backtracking() -> None:
    """Verifies ``EMAIL_REGEX`` runs in linear time (<10ms) on ReDoS payloads (b/590791535)."""
    adversarial_email = "+@" + "-." * 500 + "!"

    start = time.perf_counter()
    match = validate_email_address(adversarial_email)
    elapsed = time.perf_counter() - start

    assert match is None
    assert elapsed < _MAX_REDOS_LATENCY_SECONDS, (
        f"EMAIL_REGEX took {elapsed:.4f}s (expected < {_MAX_REDOS_LATENCY_SECONDS}s)"
    )


def test_validate_domain_prevents_redos_backtracking() -> None:
    """Verifies ``DOMAIN_REGEX`` runs in linear time (<10ms) on ReDoS payloads (b/590791535)."""
    adversarial_domain = "-." * 500 + "!"

    start = time.perf_counter()
    match = validate_domain(adversarial_domain)
    elapsed = time.perf_counter() - start

    assert match is None
    assert elapsed < _MAX_REDOS_LATENCY_SECONDS, (
        f"DOMAIN_REGEX took {elapsed:.4f}s (expected < {_MAX_REDOS_LATENCY_SECONDS}s)"
    )


@pytest.mark.parametrize(
    "payload",
    [
        "+@" + "-." * 5000 + "!",
        "user@" + "a." * 5000 + "!",
        "user@" + "a-" * 5000 + ".com!",
        "a" * 5000 + "@" + "b." * 5000 + "!",
    ],
)
def test_validate_email_address_scales_linearly_on_large_payloads(payload: str) -> None:
    """Verifies ``EMAIL_REGEX`` handles 10,000+ character non-matching inputs in linear time."""
    start = time.perf_counter()
    match = validate_email_address(payload)
    elapsed = time.perf_counter() - start

    assert match is None
    assert elapsed < _MAX_STRESS_LATENCY_SECONDS


@pytest.mark.parametrize(
    "payload",
    [
        "-." * 5000 + "!",
        "a." * 5000 + "!",
        "a-" * 5000 + ".com!",
        "sub." * 5000 + "c",
    ],
)
def test_validate_domain_scales_linearly_on_large_payloads(payload: str) -> None:
    """Verifies ``DOMAIN_REGEX`` handles 10,000+ character non-matching inputs in linear time."""
    start = time.perf_counter()
    match = validate_domain(payload)
    elapsed = time.perf_counter() - start

    assert match is None
    assert elapsed < _MAX_STRESS_LATENCY_SECONDS
