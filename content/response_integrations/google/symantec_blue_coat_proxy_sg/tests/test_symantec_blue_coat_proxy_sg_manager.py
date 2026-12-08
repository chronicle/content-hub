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
    KnownHostsPolicy,
    SymantecBlueCoatProxySGManager,
    UnknownHostKeyError,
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


@pytest.mark.parametrize("known_hosts", [None, "", "   "])
def test_configure_host_key_policy_falls_back_to_autoadd_when_omitted(
    known_hosts: str | None,
) -> None:
    """When Known Hosts is omitted or blank, legacy AutoAddPolicy is preserved."""
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=known_hosts
    )
    with mock.patch.object(manager.ssh, "connect"):
        manager._create_ssh_client()

    assert isinstance(manager.ssh._policy, paramiko.AutoAddPolicy)


def test_configure_host_key_policy_with_known_hosts_uses_known_hosts_policy(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Valid comma-separated known_hosts entries clear stale keys and enforce KnownHostsPolicy."""
    known_hosts = ", ".join(
        [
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

    with mock.patch.object(manager.ssh, "connect") as connect_mock:
        manager._create_ssh_client()

    assert isinstance(manager.ssh._policy, KnownHostsPolicy)
    assert manager.ssh.get_host_keys().lookup("stale.host") is None
    assert manager.ssh._policy.matching_keys("10.0.0.1") == [sample_rsa_key]
    assert manager.ssh._policy.matching_keys("proxysg.internal") == [sample_rsa_key]
    assert manager.ssh._policy.matching_keys("[10.0.0.2]:2222") == [other_rsa_key]
    manager.ssh._policy.missing_host_key(manager.ssh, "10.0.0.1", sample_rsa_key)
    with pytest.raises(paramiko.BadHostKeyException):
        manager.ssh._policy.missing_host_key(manager.ssh, "10.0.0.1", other_rsa_key)
    disabled = connect_mock.call_args.kwargs["disabled_algorithms"]["keys"]
    assert "ssh-ed25519" in disabled
    assert "rsa-sha2-512" not in disabled
    assert "rsa-sha2-256" not in disabled
    assert "ssh-rsa" not in disabled


def test_known_hosts_policy_rejects_unknown_host_when_known_hosts_configured(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """When Known Hosts is configured, unknown hosts trigger UnknownHostKeyError (SSHException)."""
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.99:22",
        "user",
        "pass",
        known_hosts=f"10.0.0.1 {_openssh_pubkey(sample_rsa_key)}",
    )
    with mock.patch.object(manager.ssh, "connect") as connect_mock:
        manager._create_ssh_client()

    assert "disabled_algorithms" not in connect_mock.call_args.kwargs
    with pytest.raises(UnknownHostKeyError, match="not found in known_hosts"):
        manager.ssh._policy.missing_host_key(manager.ssh, "10.0.0.99", other_rsa_key)


def test_no_acceptable_host_key_raises_unknown_host_key_error(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Server offering no key matching configured algorithms fails with 'does not match'."""
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:2224",
        "user",
        "pass",
        known_hosts=f"[10.0.0.1]:2224 {_openssh_pubkey(sample_rsa_key)}",
    )
    with mock.patch.object(
        manager.ssh,
        "connect",
        side_effect=paramiko.SSHException(
            "Incompatible ssh server (no acceptable host key)"
        ),
    ):
        with pytest.raises(UnknownHostKeyError, match="does not match"):
            manager._create_ssh_client()


@pytest.mark.parametrize(
    "delimiter",
    [", ", ","],
)
def test_configure_host_key_policy_supports_comma_delimiters(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
    delimiter: str,
) -> None:
    """Known Hosts accepts entries separated by commas while preserving host aliases."""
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

    assert isinstance(manager.ssh._policy, KnownHostsPolicy)
    assert manager.ssh._policy.matching_keys("10.0.0.1") == [sample_rsa_key]
    assert manager.ssh._policy.matching_keys("proxysg.internal") == [sample_rsa_key]
    assert manager.ssh._policy.matching_keys("[10.0.0.2]:2222") == [other_rsa_key]


def test_known_hosts_policy_supports_key_rollover_regardless_of_order(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Two keys of the same type for one host are both accepted regardless of order."""
    for first_key, second_key in (
        (sample_rsa_key, other_rsa_key),
        (other_rsa_key, sample_rsa_key),
    ):
        known_hosts = (
            f"10.0.0.1 {_openssh_pubkey(first_key)}, "
            f"10.0.0.1 {_openssh_pubkey(second_key)}"
        )
        manager = SymantecBlueCoatProxySGManager(
            "10.0.0.1:22", "user", "pass", known_hosts=known_hosts
        )
        with mock.patch.object(manager.ssh, "connect"):
            manager._create_ssh_client()

        manager.ssh._policy.missing_host_key(manager.ssh, "10.0.0.1", sample_rsa_key)
        manager.ssh._policy.missing_host_key(manager.ssh, "10.0.0.1", other_rsa_key)


def test_known_hosts_supports_trailing_comment_with_comma(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Trailing comments containing commas are not split as new entries."""
    known_hosts = (
        f"10.0.0.1 {_openssh_pubkey(sample_rsa_key)} root@proxysg, rotated, "
        f"10.0.0.2 {_openssh_pubkey(other_rsa_key)} ops, primary"
    )
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=known_hosts
    )
    with mock.patch.object(manager.ssh, "connect"):
        manager._create_ssh_client()

    assert manager.ssh._policy.matching_keys("10.0.0.1") == [sample_rsa_key]
    assert manager.ssh._policy.matching_keys("10.0.0.2") == [other_rsa_key]


def test_known_hosts_supports_double_spaces_and_hashed_hostnames(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Double spaces between fields and valid hashed hostnames are supported."""
    hashed_host = paramiko.HostKeys.hash_host("10.0.0.1")
    known_hosts = (
        f"{hashed_host}  {sample_rsa_key.get_name()}  {sample_rsa_key.get_base64()}"
    )
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=known_hosts
    )
    with mock.patch.object(manager.ssh, "connect"):
        manager._create_ssh_client()

    assert manager.ssh._policy.matching_keys("10.0.0.1") == [sample_rsa_key]


@pytest.mark.parametrize(
    "bad_known_hosts",
    [
        "10.0.0.1 bad-line",
        "# no entries",
        "# 10.0.0.1:22 SSH-2.0-OpenSSH_9.2p1 10.0.0.1 ssh-rsa AAAAB3NzaC1yc2E=",
        ",,,",
    ],
)
def test_invalid_known_hosts_raises_before_connecting(bad_known_hosts: str) -> None:
    """Malformed, comment-only, or flattened banner values fail closed before connecting."""
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=bad_known_hosts
    )
    with mock.patch.object(manager.ssh, "connect") as connect_mock:
        with pytest.raises(SymantecBlueCoatProxySGException, match="Known Hosts"):
            manager._create_ssh_client()

    connect_mock.assert_not_called()


def test_newline_separated_known_hosts_raises_before_connecting(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Newline-separated Known Hosts values are rejected before connecting."""
    multiline = (
        f"10.0.0.1 {_openssh_pubkey(sample_rsa_key)}\n"
        f"10.0.0.2 {_openssh_pubkey(other_rsa_key)}"
    )
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=multiline
    )
    with mock.patch.object(manager.ssh, "connect") as connect_mock:
        with pytest.raises(
            SymantecBlueCoatProxySGException, match="newlines are not supported"
        ):
            manager._create_ssh_client()

    connect_mock.assert_not_called()


def test_malformed_hashed_hostname_raises_before_connecting(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Malformed hashed hostnames (|1|abc|def) fail upfront before connecting."""
    bad_known_hosts = f"|1|abc|def {_openssh_pubkey(sample_rsa_key)}"
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=bad_known_hosts
    )
    with mock.patch.object(manager.ssh, "connect") as connect_mock:
        with pytest.raises(SymantecBlueCoatProxySGException, match="hashed hostname"):
            manager._create_ssh_client()

    connect_mock.assert_not_called()


def test_space_separated_multiple_keys_raises_before_connecting(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Flattened space-separated multi-key paste without commas fails closed."""
    flattened = (
        f"10.0.0.1 {_openssh_pubkey(sample_rsa_key)} "
        f"10.0.0.1 {_openssh_pubkey(other_rsa_key)}"
    )
    manager = SymantecBlueCoatProxySGManager(
        "10.0.0.1:22", "user", "pass", known_hosts=flattened
    )
    with mock.patch.object(manager.ssh, "connect") as connect_mock:
        with pytest.raises(
            SymantecBlueCoatProxySGException, match="separated by commas"
        ):
            manager._create_ssh_client()

    connect_mock.assert_not_called()


@pytest.mark.parametrize("delimiter", [", ", ","])
def test_configure_host_key_policy_raises_on_malformed_second_entry(
    sample_rsa_key: paramiko.RSAKey,
    delimiter: str,
) -> None:
    """Malformed second Known Hosts entry raises SymantecBlueCoatProxySGException before connect."""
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
