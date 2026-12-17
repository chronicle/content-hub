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
from soar_sdk.ScriptResult import EXECUTION_STATE_FAILED

from file_operation.actions import (
    TarzipFilesLinux,
    TransferFileLinuxToLinux,
    TransferFileLinuxToWindows,
    TransferFileWindowsToLinux,
    ZipFilesLinux,
)
from file_operation.core.FileOperationManager import (
    FileOperationError,
    FileOperationManager,
    KnownHostsPolicy,
    UnknownHostKeyError,
    create_file_operation_manager,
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
def test_get_server_ssh_session_falls_back_to_autoadd_when_omitted(
    known_hosts: str | None,
) -> None:
    """When Known Hosts is omitted or blank, legacy AutoAddPolicy is preserved."""
    manager = FileOperationManager(known_hosts=known_hosts)
    with mock.patch.object(paramiko.client.SSHClient, "connect") as connect_mock:
        ssh_client = manager._get_server_ssh_session("192.0.2.1", "user", "pass")

    assert isinstance(ssh_client._policy, paramiko.AutoAddPolicy)
    assert "disabled_algorithms" not in connect_mock.call_args.kwargs


def test_get_server_ssh_session_with_known_hosts_uses_known_hosts_policy(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Valid comma-separated entries enforce KnownHostsPolicy and restrict RSA algorithms."""
    known_hosts = ", ".join(
        [
            f"192.0.2.1,file-host.internal {_openssh_pubkey(sample_rsa_key)}",
            f"[192.0.2.2]:2222 {_openssh_pubkey(other_rsa_key)}",
        ]
    )
    manager = FileOperationManager(known_hosts=known_hosts)
    with mock.patch.object(paramiko.client.SSHClient, "connect") as connect_mock:
        ssh_client = manager._get_server_ssh_session("192.0.2.1", "user", "pass")

    assert isinstance(ssh_client._policy, KnownHostsPolicy)
    assert ssh_client._policy.matching_keys("192.0.2.1") == [sample_rsa_key]
    assert ssh_client._policy.matching_keys("file-host.internal") == [sample_rsa_key]
    assert ssh_client._policy.matching_keys("[192.0.2.2]:2222") == [other_rsa_key]
    ssh_client._policy.missing_host_key(ssh_client, "192.0.2.1", sample_rsa_key)
    with pytest.raises(paramiko.BadHostKeyException):
        ssh_client._policy.missing_host_key(ssh_client, "192.0.2.1", other_rsa_key)

    disabled = connect_mock.call_args.kwargs["disabled_algorithms"]["keys"]
    assert "ssh-ed25519" in disabled
    assert "rsa-sha2-512" not in disabled
    assert "rsa-sha2-256" not in disabled
    assert "ssh-rsa" not in disabled


def test_known_hosts_policy_rejects_unknown_host(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Unknown hosts trigger UnknownHostKeyError (SSHException)."""
    manager = FileOperationManager(known_hosts=f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)}")
    with mock.patch.object(paramiko.client.SSHClient, "connect") as connect_mock:
        ssh_client = manager._get_server_ssh_session("192.0.2.99", "user", "pass")

    assert "disabled_algorithms" not in connect_mock.call_args.kwargs
    with pytest.raises(UnknownHostKeyError, match="not found in known_hosts"):
        ssh_client._policy.missing_host_key(ssh_client, "192.0.2.99", other_rsa_key)


def test_no_acceptable_host_key_raises_unknown_host_key_error(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Server offering no key matching configured algorithms closes SSH and fails with 'does not match'."""
    manager = FileOperationManager(known_hosts=f"[192.0.2.1]:2224 {_openssh_pubkey(sample_rsa_key)}")
    with (
        mock.patch.object(
            paramiko.client.SSHClient,
            "connect",
            side_effect=paramiko.SSHException("Incompatible ssh server (no acceptable host key)"),
        ),
        mock.patch.object(paramiko.client.SSHClient, "close") as close_mock,
        pytest.raises(UnknownHostKeyError, match="does not match"),
    ):
        manager._get_server_ssh_session("192.0.2.1", "user", "pass", port=2224)

    close_mock.assert_called_once()


@pytest.mark.parametrize("delimiter", [", ", ","])
def test_comma_delimiters_preserve_host_aliases(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
    delimiter: str,
) -> None:
    """Comma-separated entries are parsed while preserving OpenSSH host aliases."""
    known_hosts = (
        f"192.0.2.1,file-host.internal {_openssh_pubkey(sample_rsa_key)}"
        f"{delimiter}"
        f"[192.0.2.2]:2222 {_openssh_pubkey(other_rsa_key)}"
    )
    manager = FileOperationManager(known_hosts=known_hosts)
    with mock.patch.object(paramiko.client.SSHClient, "connect"):
        ssh_client = manager._get_server_ssh_session("192.0.2.1", "user", "pass")

    assert ssh_client._policy.matching_keys("192.0.2.1") == [sample_rsa_key]
    assert ssh_client._policy.matching_keys("file-host.internal") == [sample_rsa_key]
    assert ssh_client._policy.matching_keys("[192.0.2.2]:2222") == [other_rsa_key]


def test_key_rollover_supports_multiple_keys_of_same_type(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Two keys of the same type for one host are accepted regardless of order."""
    for first_key, second_key in (
        (sample_rsa_key, other_rsa_key),
        (other_rsa_key, sample_rsa_key),
    ):
        known_hosts = (
            f"192.0.2.1 {_openssh_pubkey(first_key)}, "
            f"192.0.2.1 {_openssh_pubkey(second_key)}"
        )
        manager = FileOperationManager(known_hosts=known_hosts)
        with mock.patch.object(paramiko.client.SSHClient, "connect"):
            ssh_client = manager._get_server_ssh_session("192.0.2.1", "user", "pass")

        ssh_client._policy.missing_host_key(ssh_client, "192.0.2.1", sample_rsa_key)
        ssh_client._policy.missing_host_key(ssh_client, "192.0.2.1", other_rsa_key)


def test_trailing_comment_with_comma_is_preserved(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Commas inside trailing comments do not break entry splitting."""
    known_hosts = (
        f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)} root@fileserver, rotated, "
        f"192.0.2.2 {_openssh_pubkey(other_rsa_key)} ops, primary"
    )
    manager = FileOperationManager(known_hosts=known_hosts)
    with mock.patch.object(paramiko.client.SSHClient, "connect"):
        ssh_client = manager._get_server_ssh_session("192.0.2.1", "user", "pass")

    assert ssh_client._policy.matching_keys("192.0.2.1") == [sample_rsa_key]
    assert ssh_client._policy.matching_keys("192.0.2.2") == [other_rsa_key]


def test_single_entry_with_trailing_newline_and_key_type_in_comment(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Trailing newline and comments mentioning a key type name do not false-positive."""
    raw = f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)} backup ssh-ed25519 key\n"
    entries = parse_known_hosts(raw)
    assert len(entries) == 1
    assert entries[0].key == sample_rsa_key


def test_double_spaces_and_hashed_hostnames_are_supported(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Double spaces between fields and valid hashed hostnames are supported."""
    hashed_host = paramiko.HostKeys.hash_host("192.0.2.1")
    known_hosts = (
        f"{hashed_host}  {sample_rsa_key.get_name()}  {sample_rsa_key.get_base64()}"
    )
    manager = FileOperationManager(known_hosts=known_hosts)
    with mock.patch.object(paramiko.client.SSHClient, "connect"):
        ssh_client = manager._get_server_ssh_session("192.0.2.1", "user", "pass")

    assert ssh_client._policy.matching_keys("192.0.2.1") == [sample_rsa_key]


@pytest.mark.parametrize(
    "bad_known_hosts",
    [
        "192.0.2.1 bad-line",
        "192.0.2.1 ssh-rsa invalid_base64!!!",
        "# no entries",
        "# 192.0.2.1:22 SSH-2.0-OpenSSH_9.2p1 192.0.2.1 ssh-rsa AAAAB3NzaC1yc2E=",
        ",,,",
    ],
)
def test_invalid_known_hosts_fails_closed_before_connecting(
    bad_known_hosts: str,
) -> None:
    """Malformed, comment-only, or flattened banner entries fail closed without connecting."""
    manager = FileOperationManager(known_hosts=bad_known_hosts)
    with (
        mock.patch.object(paramiko.client.SSHClient, "connect") as connect_mock,
        pytest.raises(FileOperationError, match="Known Hosts"),
    ):
        manager._get_server_ssh_session("192.0.2.1", "user", "pass")

    connect_mock.assert_not_called()


def test_newline_separated_known_hosts_raises_before_connecting(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Newline-separated Known Hosts entries are rejected before connecting."""
    multiline = (
        f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)}\n"
        f"192.0.2.2 {_openssh_pubkey(other_rsa_key)}"
    )
    manager = FileOperationManager(known_hosts=multiline)
    with (
        mock.patch.object(paramiko.client.SSHClient, "connect") as connect_mock,
        pytest.raises(FileOperationError, match="newlines are not supported"),
    ):
        manager._get_server_ssh_session("192.0.2.1", "user", "pass")

    connect_mock.assert_not_called()


def test_malformed_hashed_hostname_raises_before_connecting(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Malformed hashed hostnames (|1|abc|def) fail upfront before connecting."""
    bad_known_hosts = f"|1|abc|def {_openssh_pubkey(sample_rsa_key)}"
    manager = FileOperationManager(known_hosts=bad_known_hosts)
    with (
        mock.patch.object(paramiko.client.SSHClient, "connect") as connect_mock,
        pytest.raises(FileOperationError, match="hashed hostname"),
    ):
        manager._get_server_ssh_session("192.0.2.1", "user", "pass")

    connect_mock.assert_not_called()


def test_space_separated_multiple_keys_raises_before_connecting(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
) -> None:
    """Flattened space-separated multi-key paste without commas fails closed."""
    flattened = (
        f"192.0.2.1 {_openssh_pubkey(sample_rsa_key)} "
        f"192.0.2.1 {_openssh_pubkey(other_rsa_key)}"
    )
    manager = FileOperationManager(known_hosts=flattened)
    with (
        mock.patch.object(paramiko.client.SSHClient, "connect") as connect_mock,
        pytest.raises(FileOperationError, match="separated by commas"),
    ):
        manager._get_server_ssh_session("192.0.2.1", "user", "pass")

    connect_mock.assert_not_called()


def test_get_server_sftp_session_reuses_ssh_session_and_closes_both() -> None:
    """SFTP sessions reuse _get_server_ssh_session() so host key validation applies."""
    manager = FileOperationManager(known_hosts="192.0.2.1 ssh-rsa AAAA")
    mock_ssh = mock.MagicMock()
    mock_sftp = mock.MagicMock()
    original_sftp_close = mock_sftp.close
    mock_ssh.open_sftp.return_value = mock_sftp

    with mock.patch.object(manager, "_get_server_ssh_session", return_value=mock_ssh) as get_ssh:
        sftp_client = manager._get_server_sftp_ssesion("192.0.2.1", "user", "pass")
        sftp_client.close()

    get_ssh.assert_called_once_with("192.0.2.1", "user", "pass", 22)
    mock_ssh.open_sftp.assert_called_once()
    original_sftp_close.assert_called_once()
    mock_ssh.close.assert_called_once()


def test_create_file_operation_manager_reads_known_hosts_config() -> None:
    """create_file_operation_manager extracts integration-level Known Hosts."""
    siemplify = mock.MagicMock()
    with mock.patch(
        "file_operation.core.FileOperationManager.extract_configuration_param",
        return_value="192.0.2.5 ssh-rsa AAAA",
    ) as mock_extract:
        manager = create_file_operation_manager(siemplify)

    assert manager.known_hosts == "192.0.2.5 ssh-rsa AAAA"
    mock_extract.assert_called_once_with(
        siemplify,
        provider_name="FileOperation",
        param_name="Known Hosts",
        default_value="",
    )


_LINUX_ACTION_CASES = [
    (
        TarzipFilesLinux,
        "Tarzip Files Linux",
        "targz_over_ssh_linux",
        {
            "server_ip": "192.0.2.1",
            "username": "user",
            "password": "pass",
            "source_folder": "/src",
            "file_filter": "*.log",
            "output_folder": "/out",
        },
        "/out/archive.tar.gz",
    ),
    (
        ZipFilesLinux,
        "Zip Files Linux",
        "zip_over_ssh_linux",
        {
            "server_ip": "192.0.2.1",
            "username": "user",
            "password": "pass",
            "source_folder": "/src",
            "file_filter": "*.log",
            "output_folder": "/out",
        },
        "/out/archive.zip",
    ),
    (
        TransferFileLinuxToLinux,
        "Transfer File Linux to Linux",
        "transfer_file_unix_to_unix",
        {
            "source_linux_file_path": "/src/a.txt",
            "source_linux_ip": "192.0.2.1",
            "source_linux_username": "user1",
            "source_linux_password": "pass1",
            "dest_linux_path": "/dst",
            "dest_linux_ip": "192.0.2.2",
            "dest_linux_username": "user2",
            "dest_linux_password": "pass2",
            "keep_file": "True",
        },
        "/dst/a.txt",
    ),
    (
        TransferFileLinuxToWindows,
        "Transfer File Linux to Windows",
        "transfer_file_unix_to_win",
        {
            "source_linux_file_path": "/src/a.txt",
            "source_linux_ip": "192.0.2.1",
            "source_linux_username": "user1",
            "source_linux_password": "pass1",
            "dest_win_path": "C:\\dst",
            "keep_file": "True",
        },
        "C:\\dst\\a.txt",
    ),
    (
        TransferFileWindowsToLinux,
        "Transfer File Windows to Linux",
        "transfer_file_win_to_unix",
        {
            "source_win_file_path": "C:\\src\\a.txt",
            "dest_linux_path": "/dst",
            "dest_linux_ip": "192.0.2.2",
            "dest_linux_username": "user2",
            "dest_linux_password": "pass2",
            "keep_file": "True",
        },
        "/dst/a.txt",
    ),
]


@pytest.mark.parametrize(
    ("action_module", "_action_name", "method_name", "params", "expected_result"),
    _LINUX_ACTION_CASES,
)
def test_linux_actions_use_create_file_operation_manager_and_succeed(
    action_module: object,
    _action_name: str,
    method_name: str,
    params: dict[str, str],
    expected_result: str,
) -> None:
    """Each Linux action instantiates FileOperationManager via create_file_operation_manager."""
    siemplify = mock.MagicMock()
    siemplify.parameters = params
    mock_manager = mock.MagicMock()
    getattr(mock_manager, method_name).return_value = expected_result

    with (
        mock.patch.object(action_module, "SiemplifyAction", return_value=siemplify),
        mock.patch.object(action_module, "create_file_operation_manager", return_value=mock_manager) as create_mgr,
    ):
        action_module.main()

    create_mgr.assert_called_once_with(siemplify)
    getattr(mock_manager, method_name).assert_called_once()
    assert siemplify.end.call_args.args[1] == expected_result


@pytest.mark.parametrize("action_case", _LINUX_ACTION_CASES)
@pytest.mark.parametrize(
    "error_factory",
    [
        lambda _k: FileOperationError("Invalid Known Hosts entry 1: unable to parse host key."),
        lambda _k: UnknownHostKeyError("Server '192.0.2.1' not found in known_hosts"),
        lambda k: paramiko.BadHostKeyException("192.0.2.1", k, k),
    ],
)
def test_linux_actions_handle_known_hosts_errors_cleanly(
    action_case: tuple[object, str, str, dict[str, str], str],
    error_factory: object,
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Each Linux action ends with EXECUTION_STATE_FAILED and clear reason on Known Hosts errors."""
    action_module, action_name, method_name, params, _expected_result = action_case
    siemplify = mock.MagicMock()
    siemplify.parameters = params
    mock_manager = mock.MagicMock()
    err = error_factory(sample_rsa_key)
    getattr(mock_manager, method_name).side_effect = err

    with (
        mock.patch.object(action_module, "SiemplifyAction", return_value=siemplify),
        mock.patch.object(action_module, "create_file_operation_manager", return_value=mock_manager),
    ):
        action_module.main()

    siemplify.end.assert_called_once_with(
        f'Error executing action "{action_name}". Reason: {err}',
        "False",
        EXECUTION_STATE_FAILED,
    )


def test_transfer_file_unix_to_unix_closes_source_sftp_on_dest_failure() -> None:
    """transfer_file_unix_to_unix closes src_sftp_client if connecting to dest_unix_ip fails."""
    manager = FileOperationManager(known_hosts="192.0.2.1 ssh-rsa AAAA")
    src_sftp = mock.MagicMock()

    with (
        mock.patch.object(
            manager,
            "_get_server_sftp_ssesion",
            side_effect=[src_sftp, UnknownHostKeyError("Server '192.0.2.2' not found in known_hosts")],
        ),
        pytest.raises(UnknownHostKeyError, match="not found in known_hosts"),
    ):
        manager.transfer_file_unix_to_unix("192.0.2.1", "u", "p", "/a", "192.0.2.2", "u", "p", "/b")

    src_sftp.close.assert_called_once()
