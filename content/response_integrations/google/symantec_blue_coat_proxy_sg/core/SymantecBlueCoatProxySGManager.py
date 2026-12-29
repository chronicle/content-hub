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
import binascii
import hmac
import re
import socket
import time
from typing import Any

import paramiko
from paramiko.hostkeys import HostKeyEntry, HostKeys, InvalidHostKey
from soar_sdk.SiemplifyDataModel import EntityTypes

from .constants import COMMANDS, SHELL_COMMAND_TIMEOUT
from .SymantecBlueCoatProxySGExceptions import SymantecBlueCoatProxySGException
from .SymantecBlueCoatProxySGParser import SymantecBlueCoatProxySGParser
from .UtilsManager import parse_command_output, split_address

ENTITY_TYPE_MAPPING = {
    "hostname": EntityTypes.HOSTNAME,
    "ip": EntityTypes.ADDRESS,
    "url": EntityTypes.URL,
}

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
HASHED_HOST_PARTS_COUNT = 4
MIN_MERGED_ENTRIES_TOKENS = 6
MIN_BASE64_KEY_LENGTH = 16
# Split comma-separated entries either immediately after the 3rd field
# (<hosts> <key_type> <base64_key>, ...) or after a trailing comment when
# followed by a new entry (valid key type or host/IP/hashed-host token),
# preserving commas inside OpenSSH host aliases and trailing comments.
KNOWN_HOSTS_KEY_END_COMMA_PATTERN = re.compile(r"^(\S+\s+\S+\s+[^,\s]+),(.*)$")
KNOWN_HOSTS_COMMENT_COMMA_PATTERN = re.compile(
    rf"^(\S+\s+\S+\s+\S+\s+.*?),(?=\s*\S+\s+(?:{_KNOWN_KEY_TYPES_REGEX})\s+\S)(.*)$"
)
KNOWN_HOSTS_COMMENT_HOST_COMMA_PATTERN = re.compile(
    r"^(\S+\s+\S+\s+\S+\s+.*?),"
    r"(?=\s*(?:\[\S+\]:\d+|\d{1,3}(?:\.\d{1,3}){3}|\|1\|\S+|[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+)\s+\S)(.*)$"
)


class UnknownHostKeyError(paramiko.SSHException):
    """Raised when a remote SSH server is not in Known Hosts or offers no matching key algorithm."""


SSH_KNOWN_HOSTS_ERRORS = (
    SymantecBlueCoatProxySGException,
    paramiko.BadHostKeyException,
    UnknownHostKeyError,
)


def _looks_like_base64_key(token: str) -> bool:
    """Return True if token looks like a valid OpenSSH base64-encoded public key.

    Returns:
        True when token decodes as valid base64 with sufficient key material.

    """
    if len(token) < MIN_BASE64_KEY_LENGTH:
        return False
    try:
        base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return False
    return True


def _validate_hashed_hostname(hostname: str, entry_num: int) -> None:
    """Validate an OpenSSH HMAC-SHA1 hashed hostname (|1|<salt>|<hash>).

    Raises:
        SymantecBlueCoatProxySGException: If the hashed hostname format or base64 data is invalid.

    """
    parts = hostname.split("|")
    if len(parts) != HASHED_HOST_PARTS_COUNT or parts[0] or parts[1] != "1":
        msg = f"Invalid Known Hosts entry {entry_num}: invalid hashed hostname '{hostname}'."
        raise SymantecBlueCoatProxySGException(msg)
    try:
        salt = base64.b64decode(parts[2], validate=True)
        digest = base64.b64decode(parts[3], validate=True)
    except (binascii.Error, ValueError) as err:
        msg = f"Invalid Known Hosts entry {entry_num}: invalid base64 in hashed hostname '{hostname}': {err}"
        raise SymantecBlueCoatProxySGException(msg) from err
    if len(salt) != HASHED_HOST_SALT_LENGTH or len(digest) != HASHED_HOST_SALT_LENGTH:
        msg = (
            f"Invalid Known Hosts entry {entry_num}: "
            f"hashed hostname '{hostname}' must have a 20-byte salt and hash."
        )
        raise SymantecBlueCoatProxySGException(msg)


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
    """Verify remote SSH host keys against all configured Known Hosts entries.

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
        SymantecBlueCoatProxySGException: If newlines are present inside the value.

    """
    remaining = known_hosts_text.strip()
    if "\n" in remaining or "\r" in remaining:
        msg = "Invalid Known Hosts: entries must be comma-separated on a single line; newlines are not supported."
        raise SymantecBlueCoatProxySGException(msg)
    chunks: list[tuple[int, str]] = []
    while remaining:
        match = (
            KNOWN_HOSTS_KEY_END_COMMA_PATTERN.match(remaining)
            or KNOWN_HOSTS_COMMENT_COMMA_PATTERN.match(remaining)
            or KNOWN_HOSTS_COMMENT_HOST_COMMA_PATTERN.match(remaining)
        )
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
        SymantecBlueCoatProxySGException: If any entry is malformed or cannot be parsed.

    """
    entries: list[HostKeyEntry] = []
    for entry_num, entry_text in _split_known_hosts_entries(known_hosts_text):
        normalized = re.sub(r"[ \t]+", " ", entry_text)
        tokens = normalized.split(" ")
        if len(tokens) >= MIN_MERGED_ENTRIES_TOKENS and any(
            tokens[i] in KNOWN_HOST_KEY_TYPES and _looks_like_base64_key(tokens[i + 1])
            for i in range(3, len(tokens) - 1)
        ):
            msg = f"Invalid Known Hosts entry {entry_num}: multiple entries must be separated by commas."
            raise SymantecBlueCoatProxySGException(msg)
        try:
            entry = HostKeyEntry.from_line(normalized, entry_num)
        except (paramiko.SSHException, InvalidHostKey, ValueError) as err:
            msg = f"Invalid Known Hosts entry {entry_num}: {err}"
            raise SymantecBlueCoatProxySGException(msg) from err
        if entry is None:
            msg = f"Invalid Known Hosts entry {entry_num}: unable to parse host key."
            raise SymantecBlueCoatProxySGException(msg)
        for hostname in entry.hostnames:
            if hostname.startswith("|"):
                _validate_hashed_hostname(hostname, entry_num)
        entries.append(entry)
    return entries


class SymantecBlueCoatProxySGManager:
    def __init__(
        self,
        ssh_root: str,
        username: str,
        password: str,
        siemplify_logger: object | None = None,
        known_hosts: str | None = None,
    ) -> None:
        """Initialize the Symantec Blue Coat ProxySG manager.

        Args:
            ssh_root: Blue Coat ProxySG SSH root (host:port).
            username: Blue Coat ProxySG username.
            password: Blue Coat ProxySG password.
            siemplify_logger: Optional Siemplify logger.
            known_hosts: Optional comma-separated OpenSSH known_hosts entries.

        """
        self.ip, self.port = split_address(ssh_root)
        self.username = username
        self.password = password
        self.siemplify_logger = siemplify_logger
        self.known_hosts = known_hosts.strip() if isinstance(known_hosts, str) and known_hosts.strip() else None
        self.parser = SymantecBlueCoatProxySGParser()
        self.ssh = paramiko.SSHClient()

    def _server_hostkey_name(self) -> str:
        """Return the OpenSSH known_hosts lookup name for the configured server and port.

        Returns:
            Hostname string formatted per OpenSSH known_hosts rules.

        """
        if self.port == paramiko.config.SSH_PORT:
            return self.ip
        return f"[{self.ip}]:{self.port}"

    def _configure_host_key_policy(self) -> dict[str, list[str]] | None:
        """Configure SSH host key verification policy before connecting.

        Loads entries from integration-level known_hosts and enforces
        KnownHostsPolicy when configured; preserves backward-compatible
        AutoAddPolicy fallback when omitted.

        Returns:
            Optional ``disabled_algorithms`` mapping restricting host-key
            negotiation to algorithms configured for the target host.

        Raises:
            SymantecBlueCoatProxySGException: If configured Known Hosts has no valid entries.

        """
        host_keys = self.ssh.get_host_keys()
        host_keys.clear()

        if self.known_hosts:
            entries = parse_known_hosts(self.known_hosts)
            if not entries:
                msg = "Invalid Known Hosts: no valid host key entries found."
                raise SymantecBlueCoatProxySGException(msg)
            policy = KnownHostsPolicy(entries)
            self.ssh.set_missing_host_key_policy(policy)

            matching_keys = policy.matching_keys(self._server_hostkey_name())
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
        self.ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return None

    def _create_ssh_client(self) -> paramiko.SSHClient:
        """Create SSH session to remote server.

        Returns:
            Connected Paramiko SSHClient object.

        Raises:
            UnknownHostKeyError: If server offers no key matching configured algorithms.
            paramiko.SSHException: If SSH connection or host key verification fails.

        """
        disabled_algorithms = self._configure_host_key_policy()
        connect_kwargs: dict[str, Any] = {
            "port": self.port,
            "username": self.username,
            "password": self.password,
        }
        if disabled_algorithms:
            connect_kwargs["disabled_algorithms"] = disabled_algorithms
        try:
            self.ssh.connect(self.ip, **connect_kwargs)
        except paramiko.SSHException as err:
            self.ssh.close()
            if disabled_algorithms and "no acceptable host key" in str(err).lower():
                msg = (
                    f"Host key for server {self._server_hostkey_name()!r} does not match: "
                    "server offered no key matching the configured Known Hosts algorithms."
                )
                raise UnknownHostKeyError(msg) from err
            raise
        return self.ssh

    @staticmethod
    def _get_full_command(command_id, **kwargs):
        """
        Get full command from command identifier.
        :param command_id: {str} the id of command
        :param kwargs: {dict} variables passed for string formatting
        :return: {str} the full command
        """
        return COMMANDS[command_id].format(**kwargs)

    def test_connectivity(self):
        """
        Test connectivity
        :return: {void}
        """
        self._create_ssh_client()
        command = self._get_full_command("help")
        self.ssh.exec_command(command)

    def get_entity_info(self, entity_type, entity_identifier):
        """
        Get entity info
        :param entity_type: {str} entity type
        :param entity_identifier: {str} entity identifier
        :return: {EntityInfo} EntityInfo object
        """
        self._create_ssh_client()
        _stdout = None
        raw_data = ""
        json_data = {}

        if entity_type == ENTITY_TYPE_MAPPING.get("hostname"):
            _stdin, _stdout, _stderr = self.ssh.exec_command(
                self._get_full_command("test_dns", identifier=entity_identifier)
            )

        if entity_type == ENTITY_TYPE_MAPPING.get("ip"):
            _stdin, _stdout, _stderr = self.ssh.exec_command(
                self._get_full_command("test_geolocation", identifier=entity_identifier)
            )

        if entity_type == ENTITY_TYPE_MAPPING.get("url"):
            _stdin, _stdout, _stderr = self.ssh.exec_command(
                self._get_full_command("test_threat_risk", identifier=entity_identifier)
            )
            raw_data += _stdout.read().decode() + "\n"
            json_data.update(parse_command_output(raw_data))
            self._create_ssh_client()
            _stdin, _stdout, _stderr = self.ssh.exec_command(
                self._get_full_command(
                    "test_content_filter", identifier=entity_identifier
                )
            )

        raw_data += _stdout.read().decode()
        json_data.update(parse_command_output(raw_data))
        if "% Error" in json_data:
            append_category_data_as_blank = {"% categories": {}, "category groups": {}}
            json_data.update(append_category_data_as_blank)
        return self.parser.build_entity_info_object(raw_data, json_data, entity_type)

    def execute_interactive_shell_commands(
        self, commands, max_bytes=60000, short_pause=1
    ):
        """
        Execute interactive shell commands
        :param commands: {[str]} list of commands to execute
        :param max_bytes: {int} maximum value in bytes that can be returned
        :param short_pause: {int} amount of seconds to wait after commands run
        :return: {dict} dictionary with commands output
        """
        self._create_ssh_client()

        with self.ssh.invoke_shell() as shell:
            shell.send(f"{self._get_full_command('enable')}\n")
            shell.send(f"{self.password}\n")
            time.sleep(short_pause)
            shell.recv(max_bytes)
            results = {}

            for command in commands:
                shell.send(f"{command}\n")
                shell.settimeout(SHELL_COMMAND_TIMEOUT)
                output = ""

                while True:
                    try:
                        batch_output = shell.recv(max_bytes).decode()
                        output += batch_output
                        time.sleep(short_pause)
                    except socket.timeout:
                        break

                results[command] = output

            return results

    def block_entity(self, entity_identifier):
        """
        Block entity
        :param entity_identifier: {str} entity identifier
        :return: {str} block command output
        """
        results = self.execute_interactive_shell_commands(
            [
                self._get_full_command("conf"),
                self._get_full_command("attack_detection"),
                self._get_full_command("client"),
                self._get_full_command("block", identifier=entity_identifier),
            ]
        )

        return results.get(
            self._get_full_command("block", identifier=entity_identifier)
        )
