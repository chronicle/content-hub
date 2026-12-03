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
import re
from typing import Any
import paramiko
from paramiko.hostkeys import HostKeyEntry, InvalidHostKey
from .SymantecBlueCoatProxySGExceptions import SymantecBlueCoatProxySGException
from .UtilsManager import split_address, parse_command_output
from .SymantecBlueCoatProxySGParser import SymantecBlueCoatProxySGParser
from .constants import COMMANDS, SHELL_COMMAND_TIMEOUT
from soar_sdk.SiemplifyDataModel import EntityTypes
import time
import socket


ENTITY_TYPE_MAPPING = {
    "hostname": EntityTypes.HOSTNAME,
    "ip": EntityTypes.ADDRESS,
    "url": EntityTypes.URL,
}

# Matches '<hosts> <key_type> <key_data_without_comma>, <remaining_entries>'
# so commas inside '<hosts>' (OpenSSH host aliases) are preserved while
# commas separating full known_hosts entries are split.
KNOWN_HOSTS_COMMA_ENTRY_PATTERN = re.compile(r"^(\S+\s+\S+\s+[^,]+?),(.*)$")


def _split_known_hosts_entries(known_hosts_text: str) -> list[tuple[int, str]]:
    """Split known_hosts text by newlines or entry-separating commas."""
    chunks: list[tuple[int, str]] = []
    for lineno, raw_line in enumerate(known_hosts_text.splitlines(), start=1):
        remaining = raw_line.strip()
        if not remaining or remaining.startswith("#"):
            continue
        while remaining:
            match = KNOWN_HOSTS_COMMA_ENTRY_PATTERN.match(remaining)
            if match:
                entry_text = match.group(1).strip()
                if entry_text:
                    chunks.append((lineno, entry_text))
                remaining = match.group(2).strip()
            else:
                chunks.append((lineno, remaining))
                break
    return chunks


def parse_known_hosts(known_hosts_text: str) -> list[HostKeyEntry]:
    """Parse OpenSSH known_hosts entries into Paramiko HostKeyEntry objects."""
    entries: list[HostKeyEntry] = []
    for lineno, line in _split_known_hosts_entries(known_hosts_text):
        try:
            entry = HostKeyEntry.from_line(line, lineno)
        except (paramiko.SSHException, InvalidHostKey, ValueError) as err:
            raise SymantecBlueCoatProxySGException(
                f"Invalid Known Hosts entry at line {lineno}: {err}"
            ) from err
        if entry is None:
            raise SymantecBlueCoatProxySGException(
                f"Invalid Known Hosts entry at line {lineno}: unable to parse host key."
            )
        entries.append(entry)
    return entries


class SymantecBlueCoatProxySGManager:
    def __init__(
        self,
        ssh_root: str,
        username: str,
        password: str,
        siemplify_logger: Any | None = None,
        known_hosts: str | None = None,
    ) -> None:
        """
        The method is used to init an object of Manager class
        :param ssh_root: {str} Blue Coat ProxySG SSH root
        :param username: {str} Blue Coat ProxySG username
        :param password: {str} Blue Coat ProxySG password
        :param siemplify_logger: Siemplify logger
        :param known_hosts: {str} Optional OpenSSH known_hosts entries
        """
        self.ip, self.port = split_address(ssh_root)
        self.username = username
        self.password = password
        self.siemplify_logger = siemplify_logger
        self.known_hosts = (
            known_hosts.strip()
            if isinstance(known_hosts, str) and known_hosts.strip()
            else None
        )
        self.parser = SymantecBlueCoatProxySGParser()
        self.ssh = paramiko.SSHClient()

    def _configure_host_key_policy(self) -> None:
        """Configure SSH host key verification policy before connecting.

        Loads entries from integration-level known_hosts and enforces
        RejectPolicy when configured; preserves backward-compatible
        AutoAddPolicy fallback when omitted.
        """
        host_keys = self.ssh.get_host_keys()
        host_keys.clear()

        if self.known_hosts:
            entries = parse_known_hosts(self.known_hosts)
            if entries:
                for entry in entries:
                    for hostname in entry.hostnames:
                        host_keys.add(hostname, entry.key.get_name(), entry.key)
                self.ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
                return

        # Backward-compatible fallback when no known_hosts entries are configured.
        self.ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    def _create_ssh_client(self) -> paramiko.SSHClient:
        """
        Create SSH session to remote server
        :return: {SSHClient} SSHClient object
        """
        self._configure_host_key_policy()
        self.ssh.connect(
            self.ip, port=self.port, username=self.username, password=self.password
        )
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
