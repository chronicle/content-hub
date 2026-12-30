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

"""Unit tests for SSL verification defaults in NsmManager."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from ..core.NSMManager import NsmManager, parse_verify_ssl


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        (None, True),
        ("", True),
        ("   ", True),
        (True, True),
        (False, False),
        ("true", True),
        ("True", True),
        ("false", False),
        ("False", False),
    ],
)
def test_parse_verify_ssl(raw_value: object, *, expected: bool) -> None:
    """Verify parse_verify_ssl defaults to True when unset and parses booleans."""
    assert parse_verify_ssl(raw_value) is expected


def test_manager_defaults_ssl_verification_enabled() -> None:
    """Verify NsmManager enables TLS verification by default."""
    dummy_cred = "placeholder"
    with patch.object(NsmManager, "get_token", return_value=b"tok"):
        manager = NsmManager(
            "https://nsm.example.com/sdkapi/",
            dummy_cred,
            dummy_cred,
            "0",
            "SiemplifyPolicy",
            "sensor1",
        )

    assert manager.session.verify is True


@pytest.mark.parametrize(
    ("ignore_ssl", "expected_verify"),
    [
        (False, True),
        (True, False),
    ],
)
def test_manager_honors_explicit_ignore_ssl(
    *,
    ignore_ssl: bool,
    expected_verify: bool,
) -> None:
    """Verify NsmManager honors explicit ignore_ssl values."""
    dummy_cred = "placeholder"
    with patch.object(NsmManager, "get_token", return_value=b"tok"):
        manager = NsmManager(
            "https://nsm.example.com/sdkapi/",
            dummy_cred,
            dummy_cred,
            "0",
            "SiemplifyPolicy",
            "sensor1",
            ignore_ssl=ignore_ssl,
        )

    assert manager.session.verify is expected_verify
