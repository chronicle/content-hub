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

"""Unit tests for SSL verification defaults in HaveIBeenPwnedManager."""

from __future__ import annotations

import pytest

from ..core.HaveIBeenPwnedManager import HaveIBeenPwnedManager


def test_manager_defaults_ssl_verification_enabled() -> None:
    """Verify HaveIBeenPwnedManager enables TLS verification by default."""
    dummy_key = "placeholder"
    manager = HaveIBeenPwnedManager(dummy_key)
    assert manager.session.verify is True


@pytest.mark.parametrize("use_ssl", [True, False])
def test_manager_honors_explicit_use_ssl(*, use_ssl: bool) -> None:
    """Verify HaveIBeenPwnedManager honors explicit use_ssl values."""
    dummy_key = "placeholder"
    manager = HaveIBeenPwnedManager(dummy_key, use_ssl=use_ssl)
    assert manager.session.verify is use_ssl
