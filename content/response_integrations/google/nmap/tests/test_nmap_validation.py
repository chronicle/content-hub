# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://apache.org
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from ..actions.ScanEntities import ScanEntities
from ..core import exceptions, utils
from ..core.NmapManager import NmapManager


class TestValidateNmapTarget:
    @pytest.mark.parametrize(
        "target",
        [
            "192.168.1.1",
            "10.0.0.0/24",
            "2001:db8::1",
            "scanme.nmap.org",
            "sub-domain.example.co.uk.",
            "192.168.1.*",
            "192.168.1.1-50,100-150",
            "fe80::1%eth0",
        ],
    )
    def test_valid_targets_allowed(self, target: str) -> None:
        assert utils.validate_nmap_target(target) == target

    @pytest.mark.parametrize(
        "malicious_target",
        [
            "",
            "   ",
            "-oN=/tmp/arbitrary_file_write.txt",
            "-oX=/tmp/out.xml",
            "--script=http-fetch",
            "-iL=/etc/passwd",
            " -sS",
            "example.com;id",
            "example.com extra_arg",
        ],
    )
    def test_invalid_or_flag_targets_rejected(self, malicious_target: str) -> None:
        with pytest.raises(exceptions.NmapValidationError):
            utils.validate_nmap_target(malicious_target)


class TestValidateNmapRootRequiredOptions:
    @pytest.mark.parametrize(
        "allowed_options",
        [
            "",
            "-sn -T4",
            "-p1-65535 -sV",
            "-pSSH -iLScanList.txt",
            "--top-ports=100",
        ],
    )
    def test_non_root_options_allowed(self, allowed_options: str) -> None:
        utils.validate_nmap_root_required_options(allowed_options)

    @pytest.mark.parametrize(
        "restricted_options",
        [
            "-sS",
            '"-sS"',
            "-sSV",
            "--spoof-mac=0",
            "--mtu=16",
            "-O",
            "-vO",
            "-Ov",
            "-Ddecoy",
            "-S1.1.1.1",
        ],
    )
    def test_root_options_and_bypasses_blocked(self, restricted_options: str) -> None:
        with pytest.raises(exceptions.NmapValidationError):
            utils.validate_nmap_root_required_options(restricted_options)


class TestNmapManagerCommandConstruction:
    @patch("subprocess.run")
    def test_end_of_options_delimiter_included(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="<nmaprun></nmaprun>",
            stderr="",
        )
        manager = NmapManager(MagicMock())
        manager.run_nmap_scan(target="scanme.nmap.org", options="-sn")

        called_cmd = mock_run.call_args[0][0]
        assert called_cmd == ["nmap", "-sn", "-oX", "-", "--", "scanme.nmap.org"]

    @patch("subprocess.run")
    def test_rejects_flag_target_before_subprocess(self, mock_run: MagicMock) -> None:
        manager = NmapManager(MagicMock())
        with pytest.raises(exceptions.NmapValidationError):
            manager.run_nmap_scan(target="-oN=/tmp/pwn.txt", options="-sn")
        mock_run.assert_not_called()


class TestScanEntitiesGracefulHandling:
    def test_invalid_entity_skipped_without_crashing(self) -> None:
        soar_mock = MagicMock()
        bad_entity = SimpleNamespace(
            identifier="-oN=/tmp/pwn.txt",
            entity_type="HOSTNAME",
            additional_properties={},
        )
        good_entity = SimpleNamespace(
            identifier="scanme.nmap.org",
            entity_type="HOSTNAME",
            additional_properties={},
        )
        soar_mock.target_entities = [bad_entity, good_entity]

        action = ScanEntities.__new__(ScanEntities)
        action.soar_action = soar_mock
        action.logger = MagicMock()
        action.supported_entity_types = ["HOSTNAME", "ADDRESS"]

        in_scope = action._get_in_scope_entities()
        assert in_scope == ["scanme.nmap.org"]
        action.logger.warn.assert_called_once()
