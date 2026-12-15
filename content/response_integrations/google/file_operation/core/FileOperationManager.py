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

# ==============================================================================
# title           :FileOperationManager.py
# description     :This Module contain all file operations functionality
# author          :org@siemplify.co
# date            :11-13-17
# python_version  :2.7
# ==============================================================================

# =====================================
#              IMPORTS               #
# =====================================
from __future__ import annotations

import base64
import binascii
import datetime
import hmac
import os
import re
import shutil
import tarfile
import uuid
import zipfile
from typing import TYPE_CHECKING

import paramiko
from paramiko.hostkeys import HostKeyEntry, HostKeys, InvalidHostKey
from TIPCommon.extraction import extract_configuration_param

if TYPE_CHECKING:
    from soar_sdk.SiemplifyAction import SiemplifyAction


# =====================================
#             CONSTANTS               #
# =====================================
ZIP_EXTENTION = ".zip"
TARGZ_EXTENTION = ".tar.gz"
TIME_STAMP_FORMAT = "{:%Y%m%d_%H%M%S_%f}"
SSH_PORT = 22
ZIP_SSH_COMMAND = "zip -r {0} {1} -i '{2}'"
TAR_SSH_COMMAND = "find {0} -name '{1}' | tar -P -cf {2} -T -"
INTEGRATION_IDENTIFIER = "FileOperation"

KNOWN_HOST_KEY_TYPES = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "ssh-dss",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
)
_KNOWN_KEY_TYPES_REGEX = "|".join(re.escape(k) for k in KNOWN_HOST_KEY_TYPES)
# Maps OpenSSH known_hosts key types to the corresponding Paramiko negotiation
# algorithms (OpenSSH 8.8+ disables legacy SHA-1 ssh-rsa and negotiates RSA via
# rsa-sha2-512 / rsa-sha2-256).
HOST_KEY_ALGORITHM_MAP: dict[str, tuple[str, ...]] = {
    "ssh-rsa": ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"),
}
HASHED_HOST_SALT_LENGTH = 20
# Split comma-separated entries either immediately after the 3rd field
# (<hosts> <key_type> <base64_key>, ...) or after a trailing comment when
# followed by a new '<hosts> <known_key_type> <key>' entry, preserving commas
# inside OpenSSH host aliases and inside trailing comments.
KNOWN_HOSTS_KEY_END_COMMA_PATTERN = re.compile(r"^(\S+\s+\S+\s+[^,\s]+),(.*)$")
KNOWN_HOSTS_COMMENT_COMMA_PATTERN = re.compile(
    rf"^(\S+\s+\S+\s+\S+\s+.*?),(?=\s*\S+\s+(?:{_KNOWN_KEY_TYPES_REGEX})\s+\S)(.*)$"
)


# =====================================
#              CLASSES                #
# =====================================
class FileOperationError(Exception):
    """
    General Exception for file operation manager
    """

    pass


class UnknownHostKeyError(paramiko.SSHException):
    """Raised when a remote SSH/SFTP server is not in Known Hosts or offers no matching key algorithm."""


SSH_KNOWN_HOSTS_ERRORS = (
    FileOperationError,
    paramiko.BadHostKeyException,
    UnknownHostKeyError,
)


HASHED_HOST_PARTS_COUNT = 4
MIN_MERGED_ENTRIES_TOKENS = 6
MIN_KEY_MATERIAL_LENGTH = 50


def _validate_hashed_hostname(hostname: str, entry_num: int) -> None:
    """Validate an OpenSSH HMAC-SHA1 hashed hostname (|1|<salt>|<hash>).

    Raises:
        FileOperationError: If the hashed hostname format or base64 data is invalid.

    """
    parts = hostname.split("|")
    if len(parts) != HASHED_HOST_PARTS_COUNT or parts[0] or parts[1] != "1":
        msg = f"Invalid Known Hosts entry {entry_num}: invalid hashed hostname '{hostname}'."
        raise FileOperationError(msg)
    try:
        salt = base64.b64decode(parts[2], validate=True)
        digest = base64.b64decode(parts[3], validate=True)
    except (binascii.Error, ValueError) as err:
        msg = f"Invalid Known Hosts entry {entry_num}: invalid base64 in hashed hostname '{hostname}': {err}"
        raise FileOperationError(msg) from err
    if len(salt) != HASHED_HOST_SALT_LENGTH or len(digest) != HASHED_HOST_SALT_LENGTH:
        msg = (
            f"Invalid Known Hosts entry {entry_num}: "
            f"hashed hostname '{hostname}' must have a 20-byte salt and hash."
        )
        raise FileOperationError(msg)


def _entry_matches_hostname(hostname: str, entry: HostKeyEntry) -> bool:
    """Return True if an OpenSSH HostKeyEntry matches the target server_hostkey_name.

    Returns:
        True if the entry matches hostname directly or via HMAC-SHA1 hash.

    """
    for entry_host in entry.hostnames:
        if entry_host == hostname:
            return True
        if (
            entry_host.startswith("|1|")
            and not hostname.startswith("|1|")
            and hmac.compare_digest(HostKeys.hash_host(hostname, entry_host), entry_host)
        ):
            return True
    return False


class KnownHostsPolicy(paramiko.MissingHostKeyPolicy):
    """Verify remote SSH/SFTP host keys against all configured Known Hosts entries.

    Supports multiple keys of the same type per host (key rollover) and avoids
    Paramiko's single-key-type lookup pitfalls with OpenSSH 8.8+ rsa-sha2-* negotiation.
    """

    def __init__(self, entries: list[HostKeyEntry]) -> None:
        self._entries = entries

    def matching_keys(self, hostname: str) -> list[paramiko.PKey]:
        """Return all configured host keys matching the given server_hostkey_name.

        Returns:
            List of Paramiko public keys matching hostname.

        """
        return [
            entry.key
            for entry in self._entries
            if entry.key is not None and _entry_matches_hostname(hostname, entry)
        ]

    def missing_host_key(
        self,
        _client: paramiko.SSHClient,
        hostname: str,
        key: paramiko.PKey,
    ) -> None:
        """Verify the server host key against configured Known Hosts entries.

        Raises:
            UnknownHostKeyError: If hostname is not present in Known Hosts.
            paramiko.BadHostKeyException: If the server key does not match any configured key.

        """
        expected_keys = self.matching_keys(hostname)
        if not expected_keys:
            msg = f"Server {hostname!r} not found in known_hosts"
            raise UnknownHostKeyError(msg)
        if any(key == expected_key for expected_key in expected_keys):
            return
        raise paramiko.BadHostKeyException(hostname, key, expected_keys[0])


def _split_known_hosts_entries(known_hosts_text: str) -> list[tuple[int, str]]:
    """Split single-line comma-separated known_hosts entries.

    Returns:
        List of (entry_number, entry_text) tuples.

    Raises:
        FileOperationError: If newlines are present inside the value.

    """
    remaining = known_hosts_text.strip()
    if "\n" in remaining or "\r" in remaining:
        msg = "Invalid Known Hosts: entries must be comma-separated on a single line; newlines are not supported."
        raise FileOperationError(msg)
    chunks: list[tuple[int, str]] = []
    while remaining:
        match = KNOWN_HOSTS_KEY_END_COMMA_PATTERN.match(remaining) or KNOWN_HOSTS_COMMENT_COMMA_PATTERN.match(remaining)
        if match:
            entry_text = match.group(1).strip()
            if entry_text:
                chunks.append((len(chunks) + 1, entry_text))
            remaining = match.group(2).strip()
        else:
            chunks.append((len(chunks) + 1, remaining))
            break
    return chunks


def parse_known_hosts(known_hosts_text: str) -> list[HostKeyEntry]:
    """Parse comma-separated OpenSSH known_hosts entries into HostKeyEntry objects.

    Returns:
        Parsed list of Paramiko HostKeyEntry objects.

    Raises:
        FileOperationError: If any entry is malformed or cannot be parsed.

    """
    entries: list[HostKeyEntry] = []
    for entry_num, entry_text in _split_known_hosts_entries(known_hosts_text):
        normalized = re.sub(r"[ \t]+", " ", entry_text)
        tokens = normalized.split(" ")
        if len(tokens) >= MIN_MERGED_ENTRIES_TOKENS and any(
            tokens[i] in KNOWN_HOST_KEY_TYPES and len(tokens[i + 1]) > MIN_KEY_MATERIAL_LENGTH
            for i in range(4, len(tokens) - 1)
        ):
            msg = f"Invalid Known Hosts entry {entry_num}: multiple entries must be separated by commas."
            raise FileOperationError(msg)
        try:
            entry = HostKeyEntry.from_line(normalized, entry_num)
        except (paramiko.SSHException, InvalidHostKey, ValueError) as err:
            msg = f"Invalid Known Hosts entry {entry_num}: {err}"
            raise FileOperationError(msg) from err
        if entry is None:
            msg = f"Invalid Known Hosts entry {entry_num}: unable to parse host key."
            raise FileOperationError(msg)
        for hostname in entry.hostnames:
            if hostname.startswith("|"):
                _validate_hashed_hostname(hostname, entry_num)
        entries.append(entry)
    return entries


class FileOperationManager:
    """Responsible for all file operations functionality."""

    def __init__(self, known_hosts: str | None = None) -> None:
        self.known_hosts = known_hosts.strip() if isinstance(known_hosts, str) and known_hosts.strip() else None

    @staticmethod
    def _server_hostkey_name(server_ip: str, port: int = SSH_PORT) -> str:
        """Return the OpenSSH known_hosts lookup name for the target server and port.

        Returns:
            Hostname string formatted per OpenSSH known_hosts rules.

        """
        if port == paramiko.config.SSH_PORT:
            return server_ip
        return f"[{server_ip}]:{port}"

    def _configure_host_key_policy(
        self,
        ssh_client: paramiko.SSHClient,
        server_ip: str,
        port: int = SSH_PORT,
    ) -> dict[str, list[str]] | None:
        """Configure SSH host key verification policy before connecting.

        Loads entries from integration-level known_hosts and enforces
        KnownHostsPolicy when configured; preserves backward-compatible
        AutoAddPolicy fallback when omitted.

        Returns:
            Optional ``disabled_algorithms`` mapping restricting host-key negotiation.

        Raises:
            FileOperationError: If configured Known Hosts has no valid entries.

        """
        host_keys = ssh_client.get_host_keys()
        host_keys.clear()

        if self.known_hosts:
            entries = parse_known_hosts(self.known_hosts)
            if not entries:
                msg = "Invalid Known Hosts: no valid host key entries found."
                raise FileOperationError(msg)
            policy = KnownHostsPolicy(entries)
            ssh_client.set_missing_host_key_policy(policy)

            matching_keys = policy.matching_keys(self._server_hostkey_name(server_ip, port))
            if not matching_keys:
                return None

            allowed_algorithms: set[str] = set()
            for key in matching_keys:
                key_name = key.get_name()
                allowed_algorithms.update(HOST_KEY_ALGORITHM_MAP.get(key_name, (key_name,)))
            preferred_keys: tuple[str, ...] = getattr(paramiko.Transport, "_preferred_keys", ())
            disabled_keys = [alg for alg in preferred_keys if alg not in allowed_algorithms]
            return {"keys": disabled_keys} if disabled_keys else None

        # Backward-compatible fallback when no known_hosts entries are configured.
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return None

    def _get_server_ssh_session(
        self,
        server_ip: str,
        username: str,
        password: str,
        port: int = SSH_PORT,
    ) -> paramiko.SSHClient:
        """Create SSH session to remote server.

        Args:
            server_ip: Remote server address.
            username: SSH username.
            password: SSH password.
            port: SSH port (defaults to 22).

        Returns:
            Connected Paramiko SSHClient.

        Raises:
            UnknownHostKeyError: If server offers no key matching configured algorithms.
            paramiko.SSHException: If SSH connection or host key verification fails.

        """
        ssh_client = paramiko.client.SSHClient()
        disabled_algorithms = self._configure_host_key_policy(ssh_client, server_ip, port)
        connect_kwargs: dict[str, object] = {
            "port": port,
            "username": username,
            "password": password,
        }
        if disabled_algorithms:
            connect_kwargs["disabled_algorithms"] = disabled_algorithms
        try:
            ssh_client.connect(server_ip, **connect_kwargs)
        except paramiko.SSHException as err:
            ssh_client.close()
            if disabled_algorithms and "no acceptable host key" in str(err).lower():
                msg = (
                    f"Host key for server {self._server_hostkey_name(server_ip, port)!r} does not match: "
                    "server offered no key matching the configured Known Hosts algorithms."
                )
                raise UnknownHostKeyError(msg) from err
            raise
        return ssh_client

    def _get_server_sftp_ssesion(
        self,
        server_ip: str,
        username: str,
        password: str,
        port: int = SSH_PORT,
    ) -> paramiko.SFTPClient:
        """Create SFTP session to remote server using the configured host key policy.

        Args:
            server_ip: Remote server address.
            username: SSH username.
            password: SSH password.
            port: SSH port (defaults to 22).

        Returns:
            Connected Paramiko SFTPClient whose close() also closes the SSH client.

        """
        ssh_client = self._get_server_ssh_session(server_ip, username, password, port)
        try:
            sftp_client = ssh_client.open_sftp()
        except Exception:
            ssh_client.close()
            raise

        original_close = sftp_client.close

        def _close_with_ssh() -> None:
            try:
                original_close()
            finally:
                ssh_client.close()

        sftp_client.close = _close_with_ssh
        return sftp_client

    def _join_unix_path(self, path, file_name):
        # Remove redundant '/' if necessary
        if path[-1] == "/":
            path = path[:-1]
        return f"{path}/{file_name}"

    def transfer_file_win_to_win(self, source_file_path, dest_path, keep_file=False):
        """
        Transfer file from windows path to another windows path
        :param source_file_path: {string}
        :param dest_path: {string}
        :param keep_file: {boolean} Indicates weather to keep the file in source
        :return: {boolean} success indicator
        """
        if not keep_file or keep_file == "False":
            shutil.move(source_file_path, dest_path)
            print(f"remove file {source_file_path}")
        else:
            shutil.copy(source_file_path, dest_path)
        return os.path.join(dest_path, os.path.basename(source_file_path))

    def transfer_file_win_to_unix(
        self,
        source_win_file_path,
        dest_unix_ip,
        dest_unix_username,
        dest_unix_password,
        dest_unix_path,
        keep_file,
    ):
        """
        Transfer file from windows path to remote unix path
        :param source_win_file_path: {string}
        :param dest_unix_ip: {string}
        :param dest_unix_username: {string}
        :param dest_unix_password: {string}
        :param dest_unix_path: {string}
        :param keep_file: {boolean} Indicates weather to keep the file in source
        :return: {boolean} success indicator
        """
        sftp_client = self._get_server_sftp_ssesion(
            dest_unix_ip, dest_unix_username, dest_unix_password
        )
        # Attach file name to destination path
        file_name = os.path.basename(source_win_file_path)
        dest_path = self._join_unix_path(dest_unix_path, file_name)
        size = sftp_client.put(source_win_file_path, dest_path)
        if not keep_file or keep_file == "False":
            print(f"remove file {source_win_file_path}")
            os.remove(source_win_file_path)
        sftp_client.close()
        if size:
            return dest_path
        raise FileOperationError("File transfer failed")

    def transfer_file_unix_to_win(
        self,
        source_unix_ip,
        source_unix_username,
        source_unix_password,
        source_unix_file_path,
        dest_win_path,
        keep_file=False,
    ):
        """
        Transfer file from remote unix path to windows path
        :param source_unix_ip: {string}
        :param source_unix_username: {string}
        :param source_unix_password: {string}
        :param source_unix_file_path: {string}
        :param dest_win_path: {string}
        :param keep_file: {boolean} Indicates weather to keep the file in source
        :return: {boolean} success indicator
        """
        sftp_client = self._get_server_sftp_ssesion(
            source_unix_ip, source_unix_username, source_unix_password
        )
        # Attach file name to destination path
        file_name = os.path.basename(source_unix_file_path)
        dest_path = os.path.join(dest_win_path, file_name)
        sftp_client.get(source_unix_file_path, dest_path)
        if not keep_file or keep_file == "False":
            print(f"remove file {source_unix_file_path}")
            sftp_client.remove(source_unix_file_path)
        sftp_client.close()
        return dest_path

    def transfer_file_unix_to_unix(
        self,
        source_unix_ip,
        source_unix_username,
        source_unix_password,
        source_unix_file_path,
        dest_unix_ip,
        dest_unix_username,
        dest_unix_password,
        dest_unix_path,
        keep_file=False,
    ):
        """
        Transfer file from remote unix path to remote unix path
        :param source_unix_ip: {string}
        :param source_unix_username: {string}
        :param source_unix_password: {string}
        :param source_unix_file_path: {string}
        :param dest_unix_ip: {string}
        :param dest_unix_username: {string}
        :param dest_unix_password: {string}
        :param dest_unix_path: {string}
        :param keep_file: {boolean} Indicates weather to keep the file in source
        :return: {boolean} success indicator
        """
        src_sftp_client = self._get_server_sftp_ssesion(
            source_unix_ip, source_unix_username, source_unix_password
        )
        dest_sftp_client = None
        try:
            dest_sftp_client = self._get_server_sftp_ssesion(
                dest_unix_ip, dest_unix_username, dest_unix_password
            )
            # Attach file name to destination path
            file_name = os.path.basename(source_unix_file_path)
            dest_path = self._join_unix_path(dest_unix_path, file_name)

            # Temporary save the file localy
            temp_file_name = str(uuid.uuid4())
            src_sftp_client.get(source_unix_file_path, temp_file_name)
            # Send local file to server
            size = dest_sftp_client.put(temp_file_name, dest_path)
            # Delete the origin file if necessary
            if size.st_size:
                if not keep_file or keep_file == "False":
                    print(f"remove file {source_unix_file_path}")
                    src_sftp_client.remove(source_unix_file_path)
                # Delete temporary file
                os.remove(temp_file_name)
                return dest_path
            raise FileOperationError("Error transfer file")
        finally:
            src_sftp_client.close()
            if dest_sftp_client is not None:
                dest_sftp_client.close()

    def zip_windows(self, source_folder, file_filter, output_folder):
        """
        Crate zip file contain all files in file_filter from specific folder path
        :param source_folder: {string} The folder with the relevant files
        :param file_filter: {string} files extension to include in zip file {ex: *.txt}
        :param output_folder: {string}
        :return: {boolean} success indicator
        """
        # Create zip file unique name (time stamp)
        zip_name = TIME_STAMP_FORMAT.format(datetime.datetime.now()) + ZIP_EXTENTION
        output_path = os.path.join(output_folder, zip_name)
        # Create zipfile object
        zipf = zipfile.ZipFile(output_path, "w")
        # Walk thought all files in source folder
        for root, dirs, files in os.walk(source_folder):
            for file_name in files:
                # Verify files extensions are suitable
                if os.path.splitext(file_name)[1] == os.path.splitext(file_filter)[1]:
                    # Add files to zip
                    zipf.write(os.path.join(root, file_name), file_name)
        zipf.close()
        return output_path

    def zip_over_ssh_linux(
        self, server_ip, username, password, source_folder, file_filter, output_folder
    ):
        """
        Create zip file over ssh on a remote linux server
        :param server_ip: {string}
        :param username: {string}
        :param password: {string}
        :param source_folder: {string} The remote server folder with the relevant files
        :param file_filter: {string} files extension to include in zip file {ex: *.txt}
        :param output_folder: {string} The remote server folder to put the zip file into
        :return: {boolean} success indicator
        """
        ssh_client = self._get_server_ssh_session(server_ip, username, password)
        # Create zip file unique name (time stamp)
        zip_name = TIME_STAMP_FORMAT.format(datetime.datetime.now()) + ZIP_EXTENTION
        output_path = self._join_unix_path(output_folder, zip_name)
        # Add all *. to file filter if necessary
        if file_filter[0:2] != "*.":
            file_filter = "*." + file_filter
        zip_command = ZIP_SSH_COMMAND.format(output_path, source_folder, file_filter)
        (stdin, stdout, stderr) = ssh_client.exec_command(zip_command)
        # Error restarting WCG service
        error = stderr.read()
        if error:
            raise FileOperationError(f"Failed to execute tar command error: {error}")
        return output_path

    def targz_windows(self, source_folder, file_filter, output_folder):
        """
        Crate targzip file contain all files in file_filter from specific folder path
        :param source_folder: {string} The folder with the relevant files
        :param file_filter: {string} files extension to include in targzip file {ex: *.txt}
        :param output_folder: {string}
        :return: {boolean} success indicator
        """
        # Create targzip file unique name (time stamp)
        tar_name = TIME_STAMP_FORMAT.format(datetime.datetime.now()) + TARGZ_EXTENTION
        output_path = os.path.join(output_folder, tar_name)
        # Create targz file object
        tarf = tarfile.TarFile(output_path, "w")
        # Walk thought all files in source folder
        for root, dirs, files in os.walk(source_folder):
            for file_name in files:
                # Verify files extensions are suitable
                if os.path.splitext(file_name)[1] == os.path.splitext(file_filter)[1]:
                    # Add files to targz
                    tarf.add(os.path.join(root, file_name), file_name)
        tarf.close()
        return output_path

    def targz_over_ssh_linux(
        self, server_ip, username, password, source_folder, file_filter, output_folder
    ):
        """
        Create targz file over ssh on a remote linux server
        :param server_ip: {string}
        :param username: {string}
        :param password: {string}
        :param source_folder: {string} The remote server folder with the relevant files
        :param file_filter: {string} files extension to include in zip file {ex: *.txt}
        :param output_folder: {string} The remote server folder to put the zip file into
        :return: {boolean} success indicator
        """
        ssh_client = self._get_server_ssh_session(server_ip, username, password)
        # Create zip file unique name (time stamp)
        tar_name = TIME_STAMP_FORMAT.format(datetime.datetime.now()) + TARGZ_EXTENTION
        output_path = self._join_unix_path(output_folder, tar_name)
        # Add all *. to file filter if necessary
        if file_filter[0:2] != "*.":
            file_filter = "*." + file_filter
        tar_command = TAR_SSH_COMMAND.format(source_folder, file_filter, output_path)
        (stdin, stdout, stderr) = ssh_client.exec_command(tar_command)
        # Error restarting WCG service
        error = stderr.read()
        if error:
            raise FileOperationError(f"Failed to execute tar command error: {error}")
        return output_path

    def get_remote_unix_file_content(
        self, server_ip, username, password, remote_file_path
    ):
        """
        Retrieve file content (file blob) from remote linux host
        :param server_ip: {string} The remote linux server address
        :param username: {string} Remote server creds
        :param password: {string} Remote server creds
        :param remote_file_path: {string} The file path on the remote server
        :return:
        """
        sftp_client = self._get_server_sftp_ssesion(server_ip, username, password)
        try:
            with sftp_client.open(remote_file_path, mode="rb") as file_content:
                return file_content.read()
        finally:
            sftp_client.close()


def create_file_operation_manager(
    siemplify: SiemplifyAction,
) -> FileOperationManager:
    """Build a FileOperationManager with integration-level Known Hosts configuration.

    Returns:
        Configured FileOperationManager instance.

    """
    known_hosts = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_IDENTIFIER,
        param_name="Known Hosts",
        default_value="",
    )
    return FileOperationManager(known_hosts=known_hosts)
