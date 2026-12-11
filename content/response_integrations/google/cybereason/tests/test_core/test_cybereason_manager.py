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

"""Hostname letter-case handling in CybereasonManager lookups (b/586914190)."""

from __future__ import annotations

import json
from typing import Any

import pytest
import requests

from cybereason.core.constants import HOSTNAME_SENSOR_KEY, IP_SENSOR_KEY
from cybereason.core.CybereasonManager import CybereasonManager
from cybereason.core.exceptions import CybereasonManagerNotFoundError
from cybereason.core.utils import get_case_variants
from cybereason.tests.common import CONFIG

STORED_FQDN = "cr-win11-t2.domain.com"
STORED_MACHINE_NAME = "CR-WIN11-T2"
STORED_SENSOR = {
    "guid": "-1845090846.1198775089551518743",
    "pylumId": "PYLUMCLIENT_ACME_CR-WIN11-T2_0050569B1A2C",
    "fqdn": STORED_FQDN,
    "machineName": STORED_MACHINE_NAME,
    "internalIpAddress": "10.0.0.15",
    "status": "Online",
    "isolated": False,
}
MACHINE_GUID = "machine-guid-1"


def _json_response(payload: dict[str, Any]) -> requests.Response:
    response = requests.Response()
    response.status_code = 200
    response._content = json.dumps(payload).encode()
    response.headers["Content-Type"] = "application/json"
    return response


class FakeCybereason:
    """Fake Cybereason API whose sensor "Equals" filter is case-sensitive."""

    def __init__(self) -> None:
        self.sensor_queries: list[str] = []

    def post(self, url: str, payload: dict[str, Any] | None) -> requests.Response:
        if url.endswith("/login.html"):
            return _json_response({})

        if url.endswith("/rest/sensors/query"):
            sensor_filter = payload["filters"][0]
            value = sensor_filter["values"][0]
            self.sensor_queries.append(value)
            sensors = [
                sensor
                for sensor in [STORED_SENSOR]
                if sensor.get(sensor_filter["fieldName"]) == value
            ]
            return _json_response({"sensors": sensors, "totalResults": len(sensors)})

        msg = f"Unexpected URL: {url}"
        raise AssertionError(msg)


@pytest.fixture
def fake_api(monkeypatch: pytest.MonkeyPatch) -> FakeCybereason:
    api = FakeCybereason()
    monkeypatch.setattr(
        requests.Session,
        "post",
        lambda _session, url, **kwargs: api.post(url, kwargs.get("json")),
    )
    return api


@pytest.fixture
def manager(fake_api: FakeCybereason) -> CybereasonManager:
    return CybereasonManager(
        api_root="https://cybereason.example.com",
        username=CONFIG.get("Username", ""),
        password=CONFIG.get("Password", ""),
        verify_ssl=False,
    )


class TestGetCaseVariants:
    @pytest.mark.parametrize(
        ("identifier", "expected"),
        [
            ("CR-WIN11-T2.DOMAIN.COM", ["CR-WIN11-T2.DOMAIN.COM", "cr-win11-t2.domain.com"]),
            ("Cr-Win11-T2", ["Cr-Win11-T2", "cr-win11-t2"]),
            ("cr-win11-t2.domain.com", ["cr-win11-t2.domain.com"]),
            ("10.0.0.15", ["10.0.0.15"]),
        ],
    )
    def test_returns_identifier_then_lowercase(
        self, identifier: str, expected: list[str]
    ) -> None:
        assert get_case_variants(identifier) == expected


class TestGetSensorDetails:
    def test_uppercase_hostname_is_found_with_lowercase_retry(
        self, manager: CybereasonManager, fake_api: FakeCybereason
    ) -> None:
        sensor = manager.get_sensor_details("CR-WIN11-T2.DOMAIN.COM", HOSTNAME_SENSOR_KEY)

        assert sensor is not None
        assert sensor.pylum_id == STORED_SENSOR["pylumId"]
        assert fake_api.sensor_queries == ["CR-WIN11-T2.DOMAIN.COM", STORED_FQDN]

    def test_exact_match_does_not_retry(
        self, manager: CybereasonManager, fake_api: FakeCybereason
    ) -> None:
        sensor = manager.get_sensor_details(STORED_FQDN, HOSTNAME_SENSOR_KEY)

        assert sensor is not None
        assert fake_api.sensor_queries == [STORED_FQDN]

    def test_ip_address_is_queried_once(
        self, manager: CybereasonManager, fake_api: FakeCybereason
    ) -> None:
        sensor = manager.get_sensor_details("10.0.0.15", IP_SENSOR_KEY)

        assert sensor is not None
        assert fake_api.sensor_queries == ["10.0.0.15"]

    def test_unknown_hostname_returns_none(
        self, manager: CybereasonManager, fake_api: FakeCybereason
    ) -> None:
        sensor = manager.get_sensor_details("UNKNOWN-HOST.DOMAIN.COM", HOSTNAME_SENSOR_KEY)

        assert sensor is None
        assert fake_api.sensor_queries == [
            "UNKNOWN-HOST.DOMAIN.COM",
            "unknown-host.domain.com",
        ]


class TestGetMachineGuidByNameOrFqdn:
    @pytest.fixture
    def lookups(
        self, manager: CybereasonManager, monkeypatch: pytest.MonkeyPatch
    ) -> list[tuple[str, str]]:
        """Emulate the case-sensitive visual search name and FQDN lookups."""
        calls: list[tuple[str, str]] = []

        def by_name(machine_name: str, _exact_match: bool) -> str:
            calls.append(("name", machine_name))
            if machine_name == STORED_MACHINE_NAME:
                return MACHINE_GUID
            msg = f"No machines found with name {machine_name}"
            raise CybereasonManagerNotFoundError(msg)

        def by_fqdn(fqdn: str) -> str:
            calls.append(("fqdn", fqdn))
            if fqdn == STORED_FQDN:
                return MACHINE_GUID
            msg = f"No machines found with fqdn {fqdn}"
            raise CybereasonManagerNotFoundError(msg)

        monkeypatch.setattr(manager, "get_machine_guid_by_name", by_name)
        monkeypatch.setattr(manager, "get_machine_guid_by_fqdn", by_fqdn)
        return calls

    def test_uppercase_fqdn_is_found_with_lowercase_retry(
        self, manager: CybereasonManager, lookups: list[tuple[str, str]]
    ) -> None:
        guid = manager.get_machine_guid_by_name_or_fqdn("CR-WIN11-T2.DOMAIN.COM")

        assert guid == MACHINE_GUID
        assert lookups == [
            ("name", "CR-WIN11-T2.DOMAIN.COM"),
            ("fqdn", "CR-WIN11-T2.DOMAIN.COM"),
            ("name", STORED_FQDN),
            ("fqdn", STORED_FQDN),
        ]

    def test_exact_machine_name_does_not_retry(
        self, manager: CybereasonManager, lookups: list[tuple[str, str]]
    ) -> None:
        guid = manager.get_machine_guid_by_name_or_fqdn(STORED_MACHINE_NAME)

        assert guid == MACHINE_GUID
        assert lookups == [("name", STORED_MACHINE_NAME)]

    def test_unknown_machine_raises_not_found(
        self, manager: CybereasonManager, lookups: list[tuple[str, str]]
    ) -> None:
        with pytest.raises(CybereasonManagerNotFoundError, match="UNKNOWN-HOST"):
            manager.get_machine_guid_by_name_or_fqdn("UNKNOWN-HOST")

        assert lookups == [
            ("name", "UNKNOWN-HOST"),
            ("fqdn", "UNKNOWN-HOST"),
            ("name", "unknown-host"),
            ("fqdn", "unknown-host"),
        ]
