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
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyDataModel import EntityTypes

from symantec_blue_coat_proxy_sg.actions import BlockEntities, EnrichEntities, Ping
from symantec_blue_coat_proxy_sg.core.SymantecBlueCoatProxySGExceptions import (
    SymantecBlueCoatProxySGException,
)
from symantec_blue_coat_proxy_sg.core.SymantecBlueCoatProxySGManager import (
    KnownHostsPolicy,
    SymantecBlueCoatProxySGManager,
    UnknownHostKeyError,
    parse_known_hosts,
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
def test_configure_host_key_policy_falls_back_to_autoadd_when_omitted(known_hosts: str | None) -> None:
    """When Known Hosts is omitted or blank, legacy AutoAddPolicy is preserved."""
    manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=known_hosts)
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
            f"192.0.2.1,proxysg.internal {_openssh_pubkey(sample_rsa_key)}",
            f"[192.0.2.2]:2222 {_openssh_pubkey(other_rsa_key)}",
        ]
    )
    manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=known_hosts)
    manager.ssh.get_host_keys().add("stale.host", sample_rsa_key.get_name(), sample_rsa_key)

    with mock.patch.object(manager.ssh, "connect") as connect_mock:
        manager._create_ssh_client()

    assert isinstance(manager.ssh._policy, KnownHostsPolicy)
    assert manager.ssh.get_host_keys().lookup("stale.host") is None
    assert manager.ssh._policy.matching_keys("192.0.2.1") == [sample_rsa_key]
    assert manager.ssh._policy.matching_keys("proxysg.internal") == [sample_rsa_key]
    assert manager.ssh._policy.matching_keys("[192.0.2.2]:2222") == [other_rsa_key]
    manager.ssh._policy.missing_host_key(manager.ssh, "192.0.2.1", sample_rsa_key)
    with pytest.raises(paramiko.BadHostKeyException):
        manager.ssh._policy.missing_host_key(manager.ssh, "192.0.2.1", other_rsa_key)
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
        "192.0.2.99:22",
        "user",
        "pass",
        known_hosts=f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)}",
    )
    with mock.patch.object(manager.ssh, "connect") as connect_mock:
        manager._create_ssh_client()

    assert "disabled_algorithms" not in connect_mock.call_args.kwargs
    with pytest.raises(UnknownHostKeyError, match="not found in known_hosts"):
        manager.ssh._policy.missing_host_key(manager.ssh, "192.0.2.99", other_rsa_key)


def test_no_acceptable_host_key_raises_unknown_host_key_error_and_closes_ssh(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Server offering no key matching configured algorithms closes SSH and fails with 'does not match'."""
    manager = SymantecBlueCoatProxySGManager(
        "192.0.2.1:2224",
        "user",
        "pass",
        known_hosts=f"[192.0.2.1]:2224 {_openssh_pubkey(sample_rsa_key)}",
    )
    with (
        mock.patch.object(
            manager.ssh,
            "connect",
            side_effect=paramiko.SSHException("Incompatible ssh server (no acceptable host key)"),
        ),
        mock.patch.object(manager.ssh, "close") as close_mock,
        pytest.raises(UnknownHostKeyError, match="does not match"),
    ):
        manager._create_ssh_client()

    close_mock.assert_called_once()


def test_connect_ssh_exception_closes_ssh_before_reraising(sample_rsa_key: paramiko.RSAKey) -> None:
    """Any SSHException during connect closes the SSH client before re-raising."""
    manager = SymantecBlueCoatProxySGManager(
        "192.0.2.1:22",
        "user",
        "pass",
        known_hosts=f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)}",
    )
    with (
        mock.patch.object(
            manager.ssh,
            "connect",
            side_effect=UnknownHostKeyError("Server '192.0.2.1' not found in known_hosts"),
        ),
        mock.patch.object(manager.ssh, "close") as close_mock,
        pytest.raises(UnknownHostKeyError, match="not found in known_hosts"),
    ):
        manager._create_ssh_client()

    close_mock.assert_called_once()


@pytest.mark.parametrize("delimiter", [", ", ","])
def test_configure_host_key_policy_supports_comma_delimiters(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
    delimiter: str,
) -> None:
    """Known Hosts accepts entries separated by commas while preserving host aliases."""
    known_hosts = (
        f"192.0.2.1,proxysg.internal {_openssh_pubkey(sample_rsa_key)}"
        f"{delimiter}"
        f"[192.0.2.2]:2222 {_openssh_pubkey(other_rsa_key)}"
    )
    manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=known_hosts)
    with mock.patch.object(manager.ssh, "connect"):
        manager._create_ssh_client()

    assert isinstance(manager.ssh._policy, KnownHostsPolicy)
    assert manager.ssh._policy.matching_keys("192.0.2.1") == [sample_rsa_key]
    assert manager.ssh._policy.matching_keys("proxysg.internal") == [sample_rsa_key]
    assert manager.ssh._policy.matching_keys("[192.0.2.2]:2222") == [other_rsa_key]


def test_known_hosts_policy_supports_key_rollover_regardless_of_order(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Two keys of the same type for one host are both accepted regardless of order."""
    for first_key, second_key in (
        (sample_rsa_key, other_rsa_key),
        (other_rsa_key, sample_rsa_key),
    ):
        known_hosts = f"192.0.2.1 {_openssh_pubkey(first_key)}, 192.0.2.1 {_openssh_pubkey(second_key)}"
        manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=known_hosts)
        with mock.patch.object(manager.ssh, "connect"):
            manager._create_ssh_client()

        manager.ssh._policy.missing_host_key(manager.ssh, "192.0.2.1", sample_rsa_key)
        manager.ssh._policy.missing_host_key(manager.ssh, "192.0.2.1", other_rsa_key)


def test_known_hosts_supports_trailing_comment_with_comma(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Trailing comments containing commas are not split as new entries."""
    known_hosts = (
        f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)} root@proxysg, rotated, "
        f"192.0.2.2 {_openssh_pubkey(other_rsa_key)} ops, primary"
    )
    manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=known_hosts)
    with mock.patch.object(manager.ssh, "connect"):
        manager._create_ssh_client()

    assert manager.ssh._policy.matching_keys("192.0.2.1") == [sample_rsa_key]
    assert manager.ssh._policy.matching_keys("192.0.2.2") == [other_rsa_key]


def test_parse_known_hosts_allows_trailing_newline_and_key_type_in_comment(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Leading/trailing newlines and comments mentioning a key type are accepted."""
    known_hosts = f"  192.0.2.1 {_openssh_pubkey(sample_rsa_key)} rotated old ssh-rsa key\n"
    entries = parse_known_hosts(known_hosts)

    assert len(entries) == 1
    assert entries[0].key == sample_rsa_key


def test_known_hosts_supports_double_spaces_and_hashed_hostnames(sample_rsa_key: paramiko.RSAKey) -> None:
    """Double spaces between fields and valid hashed hostnames are supported."""
    hashed_host = paramiko.HostKeys.hash_host("192.0.2.1")
    known_hosts = f"{hashed_host}  {sample_rsa_key.get_name()}  {sample_rsa_key.get_base64()}"
    manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=known_hosts)
    with mock.patch.object(manager.ssh, "connect"):
        manager._create_ssh_client()

    assert manager.ssh._policy.matching_keys("192.0.2.1") == [sample_rsa_key]


@pytest.mark.parametrize(
    "bad_known_hosts",
    [
        "192.0.2.1 bad-line",
        "# no entries",
        "# 192.0.2.1:22 SSH-2.0-OpenSSH_9.2p1 192.0.2.1 ssh-rsa AAAAB3NzaC1yc2E=",
        ",,,",
    ],
)
def test_invalid_known_hosts_raises_before_connecting(bad_known_hosts: str) -> None:
    """Malformed, comment-only, or flattened banner values fail closed before connecting."""
    manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=bad_known_hosts)
    with (
        mock.patch.object(manager.ssh, "connect") as connect_mock,
        pytest.raises(SymantecBlueCoatProxySGException, match="Known Hosts"),
    ):
        manager._create_ssh_client()

    connect_mock.assert_not_called()


def test_newline_separated_known_hosts_raises_before_connecting(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Newline-separated Known Hosts values are rejected before connecting."""
    multiline = f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)}\n192.0.2.2 {_openssh_pubkey(other_rsa_key)}"
    manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=multiline)
    with (
        mock.patch.object(manager.ssh, "connect") as connect_mock,
        pytest.raises(SymantecBlueCoatProxySGException, match="newlines are not supported"),
    ):
        manager._create_ssh_client()

    connect_mock.assert_not_called()


def test_malformed_hashed_hostname_raises_before_connecting(sample_rsa_key: paramiko.RSAKey) -> None:
    """Malformed hashed hostnames (|1|abc|def) fail upfront before connecting."""
    bad_known_hosts = f"|1|abc|def {_openssh_pubkey(sample_rsa_key)}"
    manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=bad_known_hosts)
    with (
        mock.patch.object(manager.ssh, "connect") as connect_mock,
        pytest.raises(SymantecBlueCoatProxySGException, match="hashed hostname"),
    ):
        manager._create_ssh_client()

    connect_mock.assert_not_called()


def test_space_separated_multiple_keys_raises_before_connecting(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Flattened space-separated multi-key paste without commas fails closed."""
    flattened = f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)} 192.0.2.1 {_openssh_pubkey(other_rsa_key)}"
    manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=flattened)
    with (
        mock.patch.object(manager.ssh, "connect") as connect_mock,
        pytest.raises(SymantecBlueCoatProxySGException, match="separated by commas"),
    ):
        manager._create_ssh_client()

    connect_mock.assert_not_called()


@pytest.mark.parametrize("delimiter", [", ", ","])
def test_configure_host_key_policy_raises_on_malformed_second_entry(
    sample_rsa_key: paramiko.RSAKey,
    delimiter: str,
) -> None:
    """Malformed second Known Hosts entry raises SymantecBlueCoatProxySGException before connect."""
    bad_known_hosts = f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)}{delimiter}192.0.2.2 bad-line"
    manager = SymantecBlueCoatProxySGManager("192.0.2.1:22", "user", "pass", known_hosts=bad_known_hosts)
    with (
        mock.patch.object(manager.ssh, "connect") as connect_mock,
        pytest.raises(SymantecBlueCoatProxySGException, match="Known Hosts"),
    ):
        manager._create_ssh_client()

    connect_mock.assert_not_called()


def test_malformed_second_entry_after_trailing_comment_raises(sample_rsa_key: paramiko.RSAKey) -> None:
    """Malformed second entry following a trailing comment is rejected instead of ignored."""
    bad_known_hosts = f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)} prod comment, 192.0.2.2 bad-line"
    with pytest.raises(SymantecBlueCoatProxySGException, match="Known Hosts"):
        parse_known_hosts(bad_known_hosts)


def _mock_config_extractor(known_hosts: str) -> mock.MagicMock:
    values = {
        "SSH Root": "192.0.2.1:22",
        "Username": "user",
        "Password": "pass",
        "Known Hosts": known_hosts,
    }
    return mock.MagicMock(side_effect=lambda _siemplify, **kwargs: values[kwargs["param_name"]])


def test_ping_action_passes_known_hosts_and_fails_on_host_key_error(sample_rsa_key: paramiko.RSAKey) -> None:
    """Ping extracts Known Hosts, passes it to manager, and fails when host key verification fails."""
    known_hosts = f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)}"
    mock_siemplify = mock.MagicMock()
    mock_manager = mock.MagicMock()
    mock_manager.test_connectivity.side_effect = UnknownHostKeyError("Server '192.0.2.1' not found in known_hosts")

    with (
        mock.patch.object(Ping, "SiemplifyAction", return_value=mock_siemplify),
        mock.patch.object(Ping, "extract_configuration_param", _mock_config_extractor(known_hosts)),
        mock.patch.object(Ping, "SymantecBlueCoatProxySGManager", return_value=mock_manager) as mgr_cls,
    ):
        Ping.main()

    assert mgr_cls.call_args.kwargs["known_hosts"] == known_hosts
    output_message, result, status = mock_siemplify.end.call_args[0]
    assert result is False
    assert status == EXECUTION_STATE_FAILED
    assert "not found in known_hosts" in output_message


def test_block_entities_action_fails_on_known_hosts_error(sample_rsa_key: paramiko.RSAKey) -> None:
    """BlockEntities passes Known Hosts and re-raises SSH_KNOWN_HOSTS_ERRORS to fail the action."""
    known_hosts = f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)}"
    entity = mock.MagicMock(identifier="192.0.2.50", entity_type=EntityTypes.ADDRESS)
    mock_siemplify = mock.MagicMock(target_entities=[entity])
    mock_manager = mock.MagicMock()
    mock_manager.block_entity.side_effect = UnknownHostKeyError("Server '192.0.2.1' not found in known_hosts")

    with (
        mock.patch.object(BlockEntities, "SiemplifyAction", return_value=mock_siemplify),
        mock.patch.object(BlockEntities, "extract_configuration_param", _mock_config_extractor(known_hosts)),
        mock.patch.object(BlockEntities, "SymantecBlueCoatProxySGManager", return_value=mock_manager) as mgr_cls,
    ):
        BlockEntities.main()

    assert mgr_cls.call_args.kwargs["known_hosts"] == known_hosts
    output_message, result, status = mock_siemplify.end.call_args[0]
    assert result is False
    assert status == EXECUTION_STATE_FAILED
    assert "not found in known_hosts" in output_message


def test_enrich_entities_action_fails_on_known_hosts_error(sample_rsa_key: paramiko.RSAKey) -> None:
    """EnrichEntities passes Known Hosts and re-raises SSH_KNOWN_HOSTS_ERRORS to fail the action."""
    known_hosts = f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)}"
    entity = mock.MagicMock(identifier="192.0.2.50", entity_type=EntityTypes.ADDRESS)
    mock_siemplify = mock.MagicMock(target_entities=[entity])
    mock_manager = mock.MagicMock()
    mock_manager.get_entity_info.side_effect = UnknownHostKeyError("Server '192.0.2.1' not found in known_hosts")

    with (
        mock.patch.object(EnrichEntities, "SiemplifyAction", return_value=mock_siemplify),
        mock.patch.object(EnrichEntities, "extract_configuration_param", _mock_config_extractor(known_hosts)),
        mock.patch.object(EnrichEntities, "extract_action_param", return_value=False),
        mock.patch.object(EnrichEntities, "SymantecBlueCoatProxySGManager", return_value=mock_manager) as mgr_cls,
    ):
        EnrichEntities.main()

    assert mgr_cls.call_args.kwargs["known_hosts"] == known_hosts
    output_message, result, status = mock_siemplify.end.call_args[0]
    assert result is False
    assert status == EXECUTION_STATE_FAILED
    assert "not found in known_hosts" in output_message


def test_ping_action_succeeds_with_known_hosts(sample_rsa_key: paramiko.RSAKey) -> None:
    """Ping completes successfully when Known Hosts verification succeeds."""
    known_hosts = f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)}"
    mock_siemplify = mock.MagicMock()
    mock_manager = mock.MagicMock()

    with (
        mock.patch.object(Ping, "SiemplifyAction", return_value=mock_siemplify),
        mock.patch.object(Ping, "extract_configuration_param", _mock_config_extractor(known_hosts)),
        mock.patch.object(Ping, "SymantecBlueCoatProxySGManager", return_value=mock_manager) as mgr_cls,
    ):
        Ping.main()

    assert mgr_cls.call_args.kwargs["known_hosts"] == known_hosts
    _, result, status = mock_siemplify.end.call_args[0]
    assert result is True
    assert status == EXECUTION_STATE_COMPLETED
