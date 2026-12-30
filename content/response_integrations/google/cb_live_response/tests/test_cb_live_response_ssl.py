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

import pytest

from ..core.Factory import ManagerFactory


@pytest.mark.parametrize("use_new_api_version", [False, True])
def test_factory_defaults_verify_ssl_true(*, use_new_api_version: bool) -> None:
    """Verify both v3 and v6 managers enable TLS verification by default."""
    dummy = "placeholder"
    manager = ManagerFactory.create_manager(
        api_root="https://defense.conferdeploy.net/",
        org_key="ORG123",
        cb_cloud_api_id="id1",
        cb_cloud_api_secret_key=dummy,
        lr_api_id="id2",
        lr_api_secret_key=dummy,
        force_check_connectivity=False,
        use_new_api_version=use_new_api_version,
    )

    assert manager.cb_cloud_session.verify is True
    assert manager.lr_session.verify is True


@pytest.mark.parametrize("use_new_api_version", [False, True])
@pytest.mark.parametrize("verify_ssl", [True, False])
def test_factory_respects_verify_ssl_flag(
    *,
    use_new_api_version: bool,
    verify_ssl: bool,
) -> None:
    """Verify explicit verify_ssl flag propagates to both HTTP sessions."""
    dummy = "placeholder"
    manager = ManagerFactory.create_manager(
        api_root="https://defense.conferdeploy.net/",
        org_key="ORG123",
        cb_cloud_api_id="id1",
        cb_cloud_api_secret_key=dummy,
        lr_api_id="id2",
        lr_api_secret_key=dummy,
        verify_ssl=verify_ssl,
        force_check_connectivity=False,
        use_new_api_version=use_new_api_version,
    )

    assert manager.cb_cloud_session.verify is verify_ssl
    assert manager.lr_session.verify is verify_ssl
