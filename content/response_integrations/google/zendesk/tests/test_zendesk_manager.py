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

from ..core.ZendeskManager import HEADERS, ZendeskManager

TEST_EMAIL = "analyst@example.com"
TEST_SERVER = "https://example.zendesk.com"


def _dummy_credential() -> str:
    return "test-value"


def test_zendesk_manager_verifies_ssl_by_default() -> None:
    """Verify TLS certificate validation is enabled by default."""
    manager = ZendeskManager(TEST_EMAIL, _dummy_credential(), TEST_SERVER)

    assert manager.session.verify is True
    assert "Authorization" in manager.session.headers
    assert "Authorization" not in HEADERS


def test_zendesk_manager_respects_verify_ssl_flag() -> None:
    """Verify verify_ssl=True and verify_ssl=False are applied to session.verify."""
    manager_enabled = ZendeskManager(
        TEST_EMAIL, _dummy_credential(), TEST_SERVER, verify_ssl=True
    )
    manager_disabled = ZendeskManager(
        TEST_EMAIL, _dummy_credential(), TEST_SERVER, verify_ssl=False
    )

    assert manager_enabled.session.verify is True
    assert manager_disabled.session.verify is False
