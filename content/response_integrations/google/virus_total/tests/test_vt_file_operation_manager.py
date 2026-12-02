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

from virus_total.core.VTFileOperationManager import FileOperationManager, SSH_PORT


def test_unused_ssh_methods_removed() -> None:
    """Verify unused SSH methods with AutoAddPolicy were removed."""
    manager = FileOperationManager()
    assert not hasattr(manager, "_get_server_ssh_session")
    assert not hasattr(manager, "zip_over_ssh_linux")
    assert not hasattr(manager, "targz_over_ssh_linux")


def test_get_remote_unix_file_content_reads_sftp_bytes() -> None:
    """Verify get_remote_unix_file_content connects via SFTP and returns bytes."""
    manager = FileOperationManager()
    mock_file = mock.MagicMock()
    mock_file.read.return_value = b"sample-file-content"
    mock_sftp = mock.MagicMock()
    mock_sftp.open.return_value = mock_file
    mock_transport = mock.MagicMock()

    with (
        mock.patch(
            "virus_total.core.VTFileOperationManager.paramiko.Transport",
            return_value=mock_transport,
        ) as transport_cls,
        mock.patch(
            "virus_total.core.VTFileOperationManager.paramiko.SFTPClient.from_transport",
            return_value=mock_sftp,
        ) as from_transport,
    ):
        result = manager.get_remote_unix_file_content(
            "10.0.0.5", "testuser", "testpass", "/tmp/sample.bin"
        )

    assert result == b"sample-file-content"
    transport_cls.assert_called_once_with("10.0.0.5", SSH_PORT)
    mock_transport.connect.assert_called_once_with(
        username="testuser", password="testpass"
    )
    from_transport.assert_called_once_with(mock_transport)
    mock_sftp.open.assert_called_once_with("/tmp/sample.bin", mode="rb")
    mock_file.read.assert_called_once_with()
