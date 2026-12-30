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

from unittest.mock import patch

import pytest

from ..core.MicrosoftManager import MicrosoftTeamsManager
from ..jobs.RefreshTokenRenewalJob import RefreshTokenJob, _parse_verify_ssl


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        (True, True),
        (False, False),
        ("true", True),
        ("True", True),
        (" false ", False),
        ("False", False),
        (None, True),
        ("", True),
    ],
)
def test_parse_verify_ssl_coerces_values(raw_value: object, expected: bool) -> None:
    """Safely coerces bool, string, and missing Verify SSL values."""
    assert _parse_verify_ssl(raw_value) is expected


@pytest.mark.parametrize(
    ("setting_value", "expected_verify_ssl"),
    [
        ("true", True),
        (True, True),
        ("false", False),
        (False, False),
        (None, True),
    ],
)
def test_build_manager_for_instance_passes_verify_ssl(
    setting_value: object,
    expected_verify_ssl: bool,
) -> None:
    """Verify RefreshTokenJob forwards Verify SSL from instance_settings."""
    job = object.__new__(RefreshTokenJob)
    instance_settings: dict[str, object] = {
        "Client ID": "client-1",
        "Secret ID": "secret-val",
        "Tenant": "tenant-1",
        "Refresh Token": "refresh-val",
        "Redirect URL": "http://localhost/",
    }
    if setting_value is not None:
        instance_settings["Verify SSL"] = setting_value

    with patch(
        "microsoft_teams.jobs.RefreshTokenRenewalJob.MicrosoftTeamsManager"
    ) as mock_manager_cls:
        job._build_manager_for_instance(instance_settings)

    mock_manager_cls.assert_called_once()
    assert mock_manager_cls.call_args.kwargs["verify_ssl"] is expected_verify_ssl


def test_microsoft_teams_manager_defaults_verify_ssl_true() -> None:
    """Verify MicrosoftTeamsManager enables TLS verification by default."""
    dummy_val = "placeholder"
    with patch.object(MicrosoftTeamsManager, "refresh_token", return_value="tok"):
        manager = MicrosoftTeamsManager(
            "client-1",
            dummy_val,
            "tenant-1",
            dummy_val,
            "http://localhost/",
            "https://graph.microsoft.com",
            "https://login.microsoftonline.com",
        )

    assert manager.session.verify is True
