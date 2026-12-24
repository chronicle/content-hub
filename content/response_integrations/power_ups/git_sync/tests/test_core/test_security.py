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

import base64
from collections.abc import Callable
import hashlib
from unittest import mock

import paramiko
import pytest

from ...core.GitManager import AlwaysVerifyPolicy, SiemplifyParamikoSSHVendor
from ...core.SiemplifyApiClient import SiemplifyApiClient


@pytest.fixture(scope="module")
def sample_rsa_key() -> paramiko.RSAKey:
    """Generate a real Paramiko RSA host key once for the test module."""
    return paramiko.RSAKey.generate(2048)


@pytest.fixture(scope="module")
def other_rsa_key() -> paramiko.RSAKey:
    """Generate a distinct Paramiko RSA host key for mismatch tests."""
    return paramiko.RSAKey.generate(2048)


def _sha256_fingerprint(key: paramiko.PKey) -> str:
    digest = hashlib.sha256(key.asbytes()).digest()
    encoded = base64.b64encode(digest).decode("ascii").rstrip("=")
    return f"SHA256:{encoded}"


def _md5_fingerprint(key: paramiko.PKey) -> str:
    digest = hashlib.md5(key.asbytes()).digest()
    return "MD5:" + ":".join(f"{b:02x}" for b in digest)


def test_ssh_connection_accepts_matching_sha256_fingerprint(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """AlwaysVerifyPolicy accepts a host key matching the configured SHA256 fingerprint."""
    logger = mock.MagicMock()
    vendor = SiemplifyParamikoSSHVendor(
        siemplify_logger=logger,
        git_server_fingerprint=_sha256_fingerprint(sample_rsa_key),
    )
    client = paramiko.SSHClient()
    policy = AlwaysVerifyPolicy(vendor)

    policy.missing_host_key(client, "git.example.com", sample_rsa_key)

    assert client.get_host_keys().check("git.example.com", sample_rsa_key)


def test_ssh_connection_accepts_matching_md5_fingerprint(
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """AlwaysVerifyPolicy accepts a host key matching the configured MD5 fingerprint."""
    logger = mock.MagicMock()
    vendor = SiemplifyParamikoSSHVendor(
        siemplify_logger=logger,
        git_server_fingerprint=_md5_fingerprint(sample_rsa_key),
    )
    client = paramiko.SSHClient()
    policy = AlwaysVerifyPolicy(vendor)

    policy.missing_host_key(client, "git.example.com", sample_rsa_key)

    assert client.get_host_keys().check("git.example.com", sample_rsa_key)


@pytest.mark.parametrize(
    "fingerprint_fn",
    [
        _sha256_fingerprint,
        _md5_fingerprint,
        lambda _k: "UNSUPPORTED:deadbeef",
    ],
)
def test_ssh_connection_rejects_mismatched_fingerprint(
    sample_rsa_key: paramiko.RSAKey,
    other_rsa_key: paramiko.RSAKey,
    fingerprint_fn: Callable[[paramiko.PKey], str],
) -> None:
    """AlwaysVerifyPolicy raises SSHException when the fingerprint does not match."""
    logger = mock.MagicMock()
    vendor = SiemplifyParamikoSSHVendor(
        siemplify_logger=logger,
        git_server_fingerprint=fingerprint_fn(other_rsa_key),
    )
    client = paramiko.SSHClient()
    policy = AlwaysVerifyPolicy(vendor)

    with pytest.raises(
        paramiko.ssh_exception.SSHException,
        match="Host key verification failed",
    ):
        policy.missing_host_key(client, "git.example.com", sample_rsa_key)


@pytest.mark.parametrize("empty_fingerprint", ["", "   ", None])
def test_ssh_connection_without_fingerprint_uses_reject_policy(
    empty_fingerprint: str | None,
    sample_rsa_key: paramiko.RSAKey,
) -> None:
    """Empty Git Server Fingerprint loads system host keys and enforces RejectPolicy."""
    logger = mock.MagicMock()
    vendor = SiemplifyParamikoSSHVendor(
        siemplify_logger=logger,
        git_server_fingerprint=empty_fingerprint or "",
    )
    real_client = paramiko.SSHClient()
    mock_channel = mock.MagicMock()
    mock_transport = mock.MagicMock()
    mock_transport.open_session.return_value = mock_channel

    with (
        mock.patch.object(paramiko, "SSHClient", return_value=real_client),
        mock.patch.object(real_client, "load_system_host_keys") as load_sys_keys,
        mock.patch.object(real_client, "connect"),
        mock.patch.object(real_client, "get_transport", return_value=mock_transport),
    ):
        vendor.run_command("git.example.com", b"git-upload-pack 'repo'")

    load_sys_keys.assert_called_once()
    assert isinstance(real_client._policy, paramiko.client.RejectPolicy)
    assert not isinstance(real_client._policy, paramiko.client.AutoAddPolicy)
    logger.info.assert_any_call("Successfully connected to git.example.com")
    logger.error.assert_not_called()

    real_client._transport = mock_transport
    with pytest.raises(paramiko.SSHException, match="not found in known_hosts"):
        real_client._policy.missing_host_key(
            real_client, "unknown.example.com", sample_rsa_key
        )


def test_siemplify_api_client_honors_verify_ssl_without_verify_false() -> None:
    """import_environment, get_ide_cards, and get_ide_item honor self.session.verify."""
    mock_response = mock.MagicMock()
    mock_response.json.return_value = []

    with mock.patch.object(SiemplifyApiClient, "validate_response"):
        api = SiemplifyApiClient(
            api_root="https://soar.example.com/api/external/v1/",
            api_key="test-key",
            use_ssl=True,
        )
        assert api.session.verify is True

        with (
            mock.patch.object(api.session, "post", return_value=mock_response) as post_mock,
            mock.patch.object(api.session, "get", return_value=mock_response) as get_mock,
        ):
            api.import_environment({"name": "Default"})
            api.get_ide_cards()
            api.get_ide_item("item-1", 1)

    for call in post_mock.call_args_list:
        assert "verify" not in call.kwargs
    for call in get_mock.call_args_list:
        assert "verify" not in call.kwargs
