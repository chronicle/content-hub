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

"""Unit tests for SSL verification defaults in AutoFocusManager."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from ..core.AutoFocusManager import AutoFocusManager


def test_manager_defaults_ssl_verification_enabled() -> None:
    """Verify AutoFocusManager passes verify_cert=True to PanAFapi by default."""
    dummy_key = "placeholder"
    with patch("pan.afapi.PanAFapi") as mock_afapi:
        AutoFocusManager(dummy_key)

    mock_afapi.assert_called_once_with(
        panrc_tag="autofocus",
        api_key=dummy_key,
        verify_cert=True,
    )


@pytest.mark.parametrize("verify_ssl", [True, False])
def test_manager_honors_explicit_verify_ssl(*, verify_ssl: bool) -> None:
    """Verify AutoFocusManager honors explicit verify_ssl values."""
    dummy_key = "placeholder"
    with patch("pan.afapi.PanAFapi") as mock_afapi:
        AutoFocusManager(dummy_key, verify_ssl=verify_ssl)

    mock_afapi.assert_called_once_with(
        panrc_tag="autofocus",
        api_key=dummy_key,
        verify_cert=verify_ssl,
    )
