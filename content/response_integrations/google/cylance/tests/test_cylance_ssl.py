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

"""Unit tests for SSL verification defaults in CylanceManager."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from ..core.CylanceManager import CylanceManager


def test_manager_defaults_ssl_verification_enabled() -> None:
    """Verify CylanceManager enables TLS verification by default."""
    dummy_cred = "placeholder"
    with patch.object(
        CylanceManager,
        "get_authentication_access_token",
        return_value="tok",
    ):
        manager = CylanceManager(
            "https://cylance.example.com",
            dummy_cred,
            dummy_cred,
            dummy_cred,
        )

    assert manager.session.verify is True


@pytest.mark.parametrize("verify_ssl", [True, False])
def test_manager_honors_explicit_verify_ssl(*, verify_ssl: bool) -> None:
    """Verify CylanceManager honors explicit verify_ssl values."""
    dummy_cred = "placeholder"
    with patch.object(
        CylanceManager,
        "get_authentication_access_token",
        return_value="tok",
    ):
        manager = CylanceManager(
            "https://cylance.example.com",
            dummy_cred,
            dummy_cred,
            dummy_cred,
            verify_ssl=verify_ssl,
        )

    assert manager.session.verify is verify_ssl
