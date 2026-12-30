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

"""Unit tests for SSL verification defaults in AWSSecurityHubManager."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from ..core.AWSSecurityHubManager import AWSSecurityHubManager


def test_manager_defaults_ssl_verification_enabled() -> None:
    """Verify AWSSecurityHubManager passes verify=True to boto3 by default."""
    mock_session = MagicMock()
    dummy_key = "placeholder"
    with patch(
        "boto3.session.Session",
        return_value=mock_session,
    ):
        AWSSecurityHubManager(dummy_key, dummy_key, "us-east-1")

    mock_session.client.assert_called_once_with(
        "securityhub",
        aws_access_key_id=dummy_key,
        aws_secret_access_key=dummy_key,
        region_name="us-east-1",
        verify=True,
    )


@pytest.mark.parametrize("verify_ssl", [True, False])
def test_manager_honors_explicit_verify_ssl(*, verify_ssl: bool) -> None:
    """Verify AWSSecurityHubManager honors explicit verify_ssl values."""
    mock_session = MagicMock()
    dummy_key = "placeholder"
    with patch(
        "boto3.session.Session",
        return_value=mock_session,
    ):
        AWSSecurityHubManager(
            dummy_key,
            dummy_key,
            "us-east-1",
            verify_ssl=verify_ssl,
        )

    mock_session.client.assert_called_once_with(
        "securityhub",
        aws_access_key_id=dummy_key,
        aws_secret_access_key=dummy_key,
        region_name="us-east-1",
        verify=verify_ssl,
    )
