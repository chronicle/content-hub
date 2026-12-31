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

"""Shared pytest fixtures for Keycloak integration tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import soar_sdk
from integration_testing.common import use_live_api
from TIPCommon.base.utils import CreateSession

from .core.product import KeycloakProduct
from .core.session import KeycloakSession

soar_sdk_dir = str(Path(soar_sdk.__file__).parent)
if soar_sdk_dir not in sys.path:
    sys.path.insert(0, soar_sdk_dir)

pytest_plugins = ("integration_testing.conftest",)


@pytest.fixture
def keycloak_product() -> KeycloakProduct:
    return KeycloakProduct()


@pytest.fixture
def script_session(
    monkeypatch: pytest.MonkeyPatch,
    keycloak_product: KeycloakProduct,
) -> KeycloakSession:
    """Mock Keycloak HTTP sessions and record request history."""
    session = KeycloakSession(keycloak_product)
    if not use_live_api():
        monkeypatch.setattr(CreateSession, "create_session", lambda: session)
        monkeypatch.setattr("requests.Session", lambda: session)
    return session
