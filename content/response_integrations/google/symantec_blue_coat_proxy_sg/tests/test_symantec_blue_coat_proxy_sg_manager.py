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

from unittest import mock

import paramiko
import pytest

from symantec_blue_coat_proxy_sg.core.SymantecBlueCoatProxySGExceptions import (
    SymantecBlueCoatProxySGException,
)
from symantec_blue_coat_proxy_sg.core.SymantecBlueCoatProxySGManager import (
    SymantecBlueCoatProxySGManager,
)


@pytest.fixture(scope="module")
def sample_rsa_key() -> paramiko.RSAKey:
    """Generate a real Paramiko RSA host key once for the test module."""
    return paramiko.RSAKey.generate(2048)


@pytest.fixture(scope="module")
def other_rsa_key() -> paramiko.RSAKey:
    """Generate a second distinct Paramiko RSA host key for mismatch tests."""
    return paramiko.RSAKey.generate(2048)


def _openssh_pubkey(key: paramiko.PKey) -> str:
    return f"{key.get_name()} {key.get_base64()}"


@pytest.mark.parametrize("known_hosts", [None, "", "   ", "# comment only\n\n"])
def test_configure_host_key_policy_falls_back_to_autoadd_when_omitted(
    known_hosts: str | None,
) -> None:
    """Without valid known_hosts entries, legacy AutoAddPolicy is preserved."""
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=known_hosts
    )
    with mock.patch.object(manager.ssh, "connect"):
        manager._create_ssh_client()

    assert isinstance(manager.ssh._policy, paramiko.AutoAddPolicy)


def test_configure_host_key_policy_with_known_hosts_uses_reject_policy(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Valid known_hosts lines populate host_keys, clear stale keys, and enforce RejectPolicy."""
    known_hosts = "\n".join(
        [
            "# Comment line",
            f"10.0.0.1,proxysg.internal {_openssh_pubkey(sample_rsa_key)}",
            f"[10.0.0.2]:2222 {_openssh_pubkey(other_rsa_key)}",
        ]
    )
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=known_hosts
    )
    manager.ssh.get_host_keys().add(
        "stale.host", sample_rsa_key.get_name(), sample_rsa_key
    )

    with mock.patch.object(manager.ssh, "connect"):
        manager._create_ssh_client()

    assert isinstance(manager.ssh._policy, paramiko.RejectPolicy)
    host_keys = manager.ssh.get_host_keys()
    assert host_keys.lookup("stale.host") is None
    assert host_keys.lookup("10.0.0.1")[sample_rsa_key.get_name()] == sample_rsa_key
    assert (
        host_keys.lookup("proxysg.internal")[sample_rsa_key.get_name()]
        == sample_rsa_key
    )
    assert host_keys.lookup("[10.0.0.2]:2222")[other_rsa_key.get_name()] == other_rsa_key
    assert host_keys.check("10.0.0.1", sample_rsa_key)
    assert not host_keys.check("10.0.0.1", other_rsa_key)


def test_reject_policy_rejects_unknown_host_when_known_hosts_configured(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """When Known Hosts is configured, unknown hosts trigger RejectPolicy SSHException."""
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.99:22",
        "user",
        "pass",
        known_hosts=f"10.0.0.1 {_openssh_pubkey(sample_rsa_key)}",
    )
    with mock.patch.object(manager.ssh, "connect"):
        manager._create_ssh_client()

    manager.ssh._transport = mock.MagicMock()
    with pytest.raises(paramiko.SSHException, match="not found in known_hosts"):
        manager.ssh._policy.missing_host_key(
            manager.ssh, "10.0.0.99", other_rsa_key
        )


@pytest.mark.parametrize(
    "delimiter",
    ["\n", ", ", ","],
)
def test_configure_host_key_policy_supports_multiple_delimiters(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
    delimiter: str,
) -> None:
    """Known Hosts accepts entries separated by newlines or commas."""
    known_hosts = (
        f"10.0.0.1,proxysg.internal {_openssh_pubkey(sample_rsa_key)}"
        f"{delimiter}"
        f"[10.0.0.2]:2222 {_openssh_pubkey(other_rsa_key)}"
    )
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=known_hosts
    )
    with mock.patch.object(manager.ssh, "connect"):
        manager._create_ssh_client()

    assert isinstance(manager.ssh._policy, paramiko.RejectPolicy)
    host_keys = manager.ssh.get_host_keys()
    assert host_keys.check("10.0.0.1", sample_rsa_key)
    assert host_keys.check("proxysg.internal", sample_rsa_key)
    assert host_keys.check("[10.0.0.2]:2222", other_rsa_key)


@pytest.mark.parametrize("delimiter", ["\n", ", "])
def test_configure_host_key_policy_raises_on_malformed_known_hosts(
    sample_rsa_key: paramiko.RSAKey,
    delimiter: str,
) -> None:
    """Malformed Known Hosts entries raise SymantecBlueCoatProxySGException before connect."""
    bad_known_hosts = (
        f"10.0.0.1 {_openssh_pubkey(sample_rsa_key)}{delimiter}10.0.0.2 bad-line"
    )
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=bad_known_hosts
    )
    with mock.patch.object(manager.ssh, "connect") as connect_mock:
        with pytest.raises(SymantecBlueCoatProxySGException, match="Known Hosts"):
            manager._create_ssh_client()

    connect_mock.assert_not_called()
