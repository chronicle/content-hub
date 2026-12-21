# Copyright 2026 VMRay GmbH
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

import pytest
import requests
from integration_testing.common import use_live_api

from .core.product import VMRay
from .core.session import VMRaySession

pytest_plugins = ("integration_testing.conftest",)


@pytest.fixture
def vmray() -> VMRay:
    """Return the canned VMRay REST API for a test to configure."""
    return VMRay()


@pytest.fixture(autouse=True)
def script_session(monkeypatch: pytest.MonkeyPatch, vmray: VMRay) -> VMRaySession:
    """Route the VMRay SDK's module-level ``requests`` calls to the mock and record them."""
    session: VMRaySession = VMRaySession(vmray)

    if not use_live_api():
        for name in ("get", "post", "put", "delete", "patch"):
            monkeypatch.setattr(requests, name, getattr(session, name))

    return session
