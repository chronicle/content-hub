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

from typing import TYPE_CHECKING

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.set_meta import set_metadata

from ...connectors import MicrosoftDefenderATPConnector
from ...core.MicrosoftDefenderATPManager import MicrosoftDefenderATPManager
from .. import common

if TYPE_CHECKING:
    import pathlib

    from TIPCommon.types import SingleJson

DEF_PATH: pathlib.Path = common.INTEGRATION_PATH / "connectors" / "MicrosoftDefenderATPConnector.yaml"
PARAMETERS: SingleJson = {
    "Login API Root": "https://login.microsoftonline.com",
    "API Root": "https://api.securitycenter.windows.com",
    "Azure Active Directory ID": "test_tenant_id",
    "Integration Client ID": "test_client_id",
    "Integration Client Secret": "test_client_secret",
    "SIEM Client ID": "test_siem_client_id",
    "SIEM Client Secret": "test_siem_client_secret",
    "Max Alerts per Cycle": 10,
    "Offset Time In Hours": 24,
    "Alert Statuses to Fetch": "New",
    "Alert Severities to Fetch": "High",
}


class _RecordingManager(MicrosoftDefenderATPManager):
    """Defender manager that records how it was created and makes no requests."""

    created: list[SingleJson]

    def __init__(self, **kwargs: object) -> None:
        self.created.append(kwargs)

    def get_alerts(self, **_: object) -> list[object]:
        return []

    def get_detections_siem(self, **_: object) -> list[object]:
        return []


@pytest.fixture(name="managers")
def managers_fixture(monkeypatch: pytest.MonkeyPatch) -> list[SingleJson]:
    """Replace the connector's manager class and return the recorded constructor arguments."""
    created: list[SingleJson] = []
    monkeypatch.setattr(_RecordingManager, "created", created, raising=False)
    monkeypatch.setattr(MicrosoftDefenderATPConnector, "MicrosoftDefenderATPManager", _RecordingManager)
    return created


@set_metadata(
    connector_def_file_path=DEF_PATH,
    external_context=MockExternalContext(),
    # extract_connector_param treats a boolean False as empty, so use the string form.
    parameters={**PARAMETERS, "Verify SSL": "False"},
)
def test_connector_passes_disabled_verify_ssl_to_both_clients(managers: list[SingleJson]) -> None:
    MicrosoftDefenderATPConnector.main(is_test_run=True)

    assert [manager["verify_ssl"] for manager in managers] == [False, False]


@set_metadata(
    connector_def_file_path=DEF_PATH,
    external_context=MockExternalContext(),
    parameters=PARAMETERS,
)
def test_connector_verifies_ssl_when_parameter_is_not_set(managers: list[SingleJson]) -> None:
    MicrosoftDefenderATPConnector.main(is_test_run=True)

    assert [manager["verify_ssl"] for manager in managers] == [True, True]
