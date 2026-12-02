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
# title           :SshManager.py
# description     :This Module contain all SSH remote operations functionality
# author          :danield@siemplify.co
# date            :1-2-18
# python_version  :2.7
# ==============================================================================

# =====================================
#              IMPORTS                #
# =====================================
from __future__ import annotations

import base64
import re
import shlex
from typing import TYPE_CHECKING

import paramiko
from paramiko import client
from paramiko.hostkeys import HostKeyEntry, InvalidHostKey
from TIPCommon.extraction import extract_action_param, extract_configuration_param

if TYPE_CHECKING:
    from soar_sdk.SiemplifyAction import SiemplifyAction

# =====================================
#             CONSTANTS               #
# =====================================
CON_LIST_RUNNING_PROCESS = "ps -aux"  # List all running processes
CON_LOGOFF_USER = "pkill -KILL -u {0}"  # Logoff user (argument is shlex-quoted)
CON_KILL_PROCESS = "kill -9 {0}"  # Kill process by PID
CON_PKILL_PROCESS = "pkill {0}"  # Kill processes by name
CON_KILLALL_PROCESS = "killall -9 {0}"  # Kill all processes by name
CON_SHUTDOWN_COMMAND = (
    "shutdown -h {0}"  # Shutdown machine with option to specify timeframe
)
CON_REBOOT_COMMAND = "reboot"  # Shutdown machine with option to specify timeframe
CON_LIST_IPTABLES_RULE = "iptables -S {0}"  # Lists all IPtables rules and gives the option to specifiy chain (INPUT, OUTPUT, TCP, etc)
CON_LIST_IPTABLES_RULE_TABLE = "iptables -L {0} {1}"  # Lists all IPtables rules as table and gives the option to specifiy chain (INPUT, OUTPUT, TCP, etc) and show number of packets for rule
CON_DELETE_IPTABLES_RULE = "iptables -D {0}"  # Delete IPtables rules
CON_ADD_IPTABLES_RULE = "iptables -A {0}"  # Add IPtables rules
CON_CHECK_IPTABLES_RULE = "iptables -C {0}"  # Checks IPtables rules
CON_BLOCK_IPADDRESS_RULE = (
    "iptables -I INPUT -s {0} -j DROP"  # Blocks IP Address via IPtables
)
CON_ALLOW_IPADDRESS_RULE = (
    "iptables -A INPUT -s {0} -j ACCEPT"  # Allows IP Address via IPtables
)
CON_CHECK_ALLOW_IPADDRESS_RULE = (
    "iptables -C INPUT -s {0} -j ACCEPT"  # Checks IPtables rules for allowed IP Address
)
CON_CHECK_BLOCK_IPADDRESS_RULE = (
    "iptables -C INPUT -s {0} -j DROP"  # Checks IPtables rules for blocked IP Address
)
CON_SAVE_IPTABLES = "service iptables save"  # Saves IPtables
CON_LIST_CONNECTIONS = "netstat -tnpa"

# Mirrors iptables' own argument rules (xshared.c assert_valid_chain_name and
# option parsing): a value may not contain whitespace and may not start with
# '-' or '!' (which would be parsed as an option / negation). Anything else is
# accepted and passed through shell-escaped, so no value that iptables itself
# would accept is rejected here. Shell metacharacters are neutralised by
# shlex.quote(), not by this pattern.
IPTABLES_ARGUMENT_PATTERN = re.compile(r"^[^\s!-]\S*$")
# Matches '<hosts> <key_type> <key_data_without_comma>, <remaining_entries>'
# so commas inside '<hosts>' (OpenSSH host aliases) are preserved while
# commas separating full known_hosts entries are split.
KNOWN_HOSTS_COMMA_ENTRY_PATTERN = re.compile(r"^(\S+\s+\S+\s+[^,]+?),(.*)$")


# =====================================
#              CLASSES                #
# =====================================
class SshManagerError(Exception):
    """
    General Exception for SSH manager
    """

    pass


def sanitize_iptables_argument(value: str | None, name: str) -> str:
    """Validate and shell-escape a single user-supplied iptables argument.

    Args:
        value: Raw value from the action parameters.
        name: Human-readable parameter name used in error messages.

    Returns:
        A shell-safe argument, or an empty string when the value is empty.

    Raises:
        SshManagerError: If the value contains whitespace or starts with '-' or '!'.
    """
    if not value or not isinstance(value, str):
        return ""
    cleaned_value = value.strip()
    if not cleaned_value:
        return ""
    if not IPTABLES_ARGUMENT_PATTERN.fullmatch(cleaned_value):
        raise SshManagerError(
            f"Invalid {name} '{cleaned_value}': it cannot contain whitespace "
            "or start with '-' or '!'."
        )
    return shlex.quote(cleaned_value)


def sanitize_iptables_chain(chain: str | None) -> str:
    """Validate and shell-escape an iptables chain name supplied by the user.

    An empty value is returned as-is so that `iptables -S` lists every chain,
    which is the action's documented default behaviour.

    Args:
        chain: Raw chain value from the action parameters.

    Returns:
        A shell-safe argument for the iptables command.

    Raises:
        SshManagerError: If the value cannot be a valid iptables chain name.
    """
    return sanitize_iptables_argument(chain, "iptables chain name")


def sanitize_ip_address(ip_address: str | None) -> str:
    """Validate and shell-escape the address argument for `iptables -s`.

    Deliberately not restricted to literal IPs: iptables accepts hostnames,
    comma-separated lists and address/mask forms here, so only shell/option
    injection is prevented.

    Args:
        ip_address: Raw IP address, network, or host value.

    Returns:
        A shell-safe argument for the iptables command.

    Raises:
        SshManagerError: If the value is empty, contains whitespace, or starts
            with '-' or '!'.
    """
    safe_value = sanitize_iptables_argument(ip_address, "IP address")
    if not safe_value:
        raise SshManagerError("IP address cannot be empty.")
    return safe_value


def shell_escape_arguments(value: str | None) -> str:
    """Re-quote each whitespace-separated argument so the remote shell runs it literally.

    Keeps multi-argument values (e.g. "-f nginx", "+5 going down") working
    exactly as before, while shell metacharacters (';', '|', '$()', ...) are
    passed as plain text instead of being interpreted.

    Args:
        value: Raw value from the action parameters.

    Returns:
        The same arguments, each one shell-escaped.

    Raises:
        SshManagerError: If the value has unbalanced quotes.
    """
    try:
        return shlex.join(shlex.split(value or ""))
    except ValueError as err:
        raise SshManagerError(f"Invalid value '{value}': {err}.") from err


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
            raise SshManagerError(
                f"Invalid Known Hosts entry at line {lineno}: {err}"
            ) from err
        if entry is None:
            raise SshManagerError(
                f"Invalid Known Hosts entry at line {lineno}: unable to parse host key."
            )
        entries.append(entry)
    return entries


class SshManager:
    """
    Responsible for all SSH operations functionality
    """

    def __init__(
        self,
        server: str,
        username: str,
        password: str,
        port: int = 22,
        known_hosts: str | None = None,
    ) -> None:
        self.server = server
        self.port = port
        self.username = username
        self.password = password
        self.known_hosts = (
            known_hosts.strip()
            if isinstance(known_hosts, str) and known_hosts.strip()
            else None
        )
        self.client = client.SSHClient()

    def _configure_host_key_policy(self) -> None:
        """Configure SSH host key verification policy before connecting.

        Loads entries from integration-level known_hosts and enforces
        RejectPolicy when configured; preserves backward-compatible
        AutoAddPolicy fallback when omitted.
        """
        host_keys = self.client.get_host_keys()
        host_keys.clear()

        if self.known_hosts:
            entries = parse_known_hosts(self.known_hosts)
            if entries:
                for entry in entries:
                    for hostname in entry.hostnames:
                        host_keys.add(hostname, entry.key.get_name(), entry.key)
                self.client.set_missing_host_key_policy(client.RejectPolicy())
                return

        # Backward-compatible fallback when no known_hosts entries are configured.
        self.client.set_missing_host_key_policy(client.AutoAddPolicy())

    def _create_ssh_client(self):
        """
        Create SSH session to remote server
        :return: {object} paramiko SSHClient
        """
        self._configure_host_key_policy()
        self.client.connect(
            self.server,
            port=self.port,
            username=self.username,
            password=self.password,
            timeout=4,
        )

    def _create_sftp_client(self):
        """
        Create SFTP session to remote server using the configured host key policy.
        :return: {object} sftp client object (paramiko data model)
        """
        self._create_ssh_client()
        return self.client.open_sftp()

    def _run_command(self, command):
        """
        Run command on remote host
        :param command: {string} The command to run
        :return: {boolean}
        """
        if self.client.get_transport() and not self.client.get_transport().is_active():
            self._create_ssh_client()
        (stdin, stdout, stderr) = self.client.exec_command(command)
        status_code = stdout.channel.recv_exit_status()
        return status_code, stdout, stderr

    def test_conectivity(self):
        """
        Validates connectivity
        :return: {boolean} True/False
        """
        self._create_ssh_client()
        return True

    def list_file(self, remote_folder_path):
        """
        lists files on remote host
        :param remote_folder_path: {string} the folder path in the remote host
        :return: {string} list of files in directory
        """
        file_list = []
        sftp_client = self._create_sftp_client()
        try:
            remote_files = sftp_client.listdir(remote_folder_path)
            for file in remote_files:
                file_list.append(file)
        finally:
            sftp_client.close()
            self.client.close()
        return file_list

    def get_file(self, file_path):
        """
        Get file from remote host
        :param remote_path: {string} the file path in the remote host
        :return: {string} file content (in base64)
        """
        sftp_client = self._create_sftp_client()
        try:
            with sftp_client.open(file_path, mode="rb") as remote_file:
                base64_file = base64.encodebytes(remote_file.read())
        finally:
            sftp_client.close()
            self.client.close()
        return base64_file

    def list_process(self):
        """
        List all running processes in remote host
        :return: {list of strings}
        """
        self._create_ssh_client()
        status_code, output, error = self._run_command(CON_LIST_RUNNING_PROCESS)
        process_result = output.readlines()
        self.client.close()
        # Creates a list result values inside a list after the header
        header = " ".join(process_result[0].strip().split()).split()
        process_data = [
            process.strip().split(None, len(header) - 1)
            for process in process_result[1:]
        ]
        # connection_data = map(lambda s: s.strip().split(None), netstat_result[1:])
        data_table = []
        for lines in process_data:
            data_table.append(",".join(lines))
        data_table = [",".join(header)] + data_table
        return status_code, data_table, error

    def logoff_user(self, username):
        """
        Logoff user in remote host
        :param username: {string} the username to logff
        :return: {boolean}
        """
        self._create_ssh_client()
        logoff_command = CON_LOGOFF_USER.format(shlex.quote(username))
        status_code, output, error = self._run_command(logoff_command)
        self.client.close()
        return status_code

    def terminate_process(self, process):
        """
        Terminate process in remote host
        :param process: {string} The process name or ID to terminate
        :return: {boolean}
        """
        if process.isdigit():
            kill_command = CON_KILL_PROCESS.format(process)
        else:
            kill_command = CON_PKILL_PROCESS.format(shell_escape_arguments(process))
        self._create_ssh_client()
        status_code, output, error = self._run_command(kill_command)
        self.client.close()
        return status_code

    def shutdown(self, wait_time="now"):
        """
        Shutdown remote host
        :param wait_time: {string} Time to wait before shutdown in minutes
        :return: {boolean}
        """
        shutdown_command = CON_SHUTDOWN_COMMAND.format(shell_escape_arguments(wait_time))
        self._create_ssh_client()
        status_code, output, error = self._run_command(shutdown_command)
        print(status_code)
        self.client.close()
        return status_code

    def reboot(self):
        """
        Reboot remote host
        :param wait_time: {string} Time to wait before reboot in minutes
        :return: {boolean}
        """
        self._create_ssh_client()
        reboot_command = CON_REBOOT_COMMAND
        status_code, output, error = self._run_command(reboot_command)
        print(status_code)
        self.client.close()
        return status_code

    def list_iptables_rules(
        self, chain: str | None = ""
    ) -> tuple[int, list[str], paramiko.ChannelFile]:
        """List all iptables rules in remote host.

        Args:
            chain: Iptables chain to list (for example: INPUT, OUTPUT).

        Returns:
            Exit status code, CSV data table rows, and stderr channel stream.

        Raises:
            SshManagerError: If the chain name is not a valid iptables chain name.
        """
        # Validate before connecting so bad input never reaches the remote shell.
        safe_chain = sanitize_iptables_chain(chain)
        self._create_ssh_client()
        list_rules = CON_LIST_IPTABLES_RULE.format(safe_chain).strip()
        status_code, output, error = self._run_command(list_rules)
        # Using readlines in order to create a list of the the command that was ran
        iptables_results = output.readlines()
        # List of header columns
        header = ["-", "Chain", "Rule"]
        # Creates a list result values inside a list after the header
        iptables_data = [
            s.strip().split(None, len(header) - 1) for s in iptables_results
        ]
        data_table = []
        for lines in iptables_data:
            data_table.append(",".join(lines))
        data_table = [",".join(header)] + data_table
        self.client.close()
        return status_code, data_table, error

    def list_iptables_rules_table(self, chain="", show_number_packets=""):
        # CR: it's not the same as above? use only one func for it
        """
        List all iptables rules in remote host in a table
        :chain: {string} the iptables chain that you wish to see (example: INPUT, OUTPUT, etc.)
        :show_number_packets: {string} Displays the number of packets that have matched each rule
        :return: {list of strings}
        """
        self._create_ssh_client()
        list_rules = CON_LIST_IPTABLES_RULE_TABLE.format(chain, show_number_packets)
        status_code, output, error = self._run_command(list_rules)
        for line in output:
            print(line.strip("\n"))
        self.client.close()
        return True

    def delete_iptables_rule(self, rule):
        """
        Delete iptable rule in remote host
        :param rule: {string} The iptables rule to delete (Example: INPUT -s 192.168.1.1 -j DROP)
        :return: {boolean}
        """
        delete_rule = CON_DELETE_IPTABLES_RULE.format(rule)
        self._create_ssh_client()
        run_status_code, *_ = self._run_command(delete_rule)
        self.client.close()
        if run_status_code == 0:
            return (
                f"Successfully deleted {rule} iptables rule on remote machine",
                run_status_code,
            )
        return (
            f"Failed to delete {rule} iptables rule on remote machine",
            run_status_code,
        )

    def add_iptables_rule(self, rule):
        """
        Add rule to iptables in remote host
        :param rule: {string} The iptables rule to add (Example: INPUT -s 192.168.1.1 -j DROP)
        :return: {boolean}
        """
        add_rule = CON_ADD_IPTABLES_RULE.format(rule)
        check_rule = CON_CHECK_IPTABLES_RULE.format(add_rule)
        self._create_ssh_client()
        check_status_code, check_output, check_error = self._run_command(check_rule)
        # In order to prevent from having a rule added more then once I check if the rule is there.
        if check_status_code != 0:
            run_status_code, run_output, run_error = self._run_command(add_rule)
            self.client.close()
            if run_status_code == 0:
                return f"Successfully added rules {rule} via iptables", run_status_code
            else:
                return f"Failed to add rule {rule} via iptables", run_status_code
        self.client.close()
        return "The specified rule already exists on the remote machine"

    def block_ip_in_iptables(self, ip_address: str | None) -> tuple[str, int]:
        # CR: Document the desire rule format (put an example for root)
        """Block IP address in remote host iptables.

        Args:
            ip_address: IP address, CIDR network, or host to block in iptables.

        Returns:
            Status message and command exit status code.

        Raises:
            SshManagerError: If the value is not a valid iptables address argument.
        """
        safe_ip = sanitize_ip_address(ip_address)
        self._create_ssh_client()
        add_rule = CON_BLOCK_IPADDRESS_RULE.format(safe_ip)
        check_rule = CON_CHECK_BLOCK_IPADDRESS_RULE.format(safe_ip)
        # In order to prevent from having a rule added more then once I check if the rule is there.
        check_status_code, check_output, check_error = self._run_command(check_rule)
        if check_status_code != 0:
            run_status_code, run_output, run_error = self._run_command(add_rule)
            self.client.close()
            if run_status_code == 0:
                return (
                    f"Successfully added rule to block '{ip_address}' via iptables",
                    run_status_code,
                )
            else:
                return (
                    f"Failed to add rule to block '{ip_address}' on remote machine",
                    run_status_code,
                )
        self.client.close()
        return (
            f"Already blocking '{ip_address}' on the remote machine",
            check_status_code,
        )

    def allow_ip_in_iptables(self, ip_address: str | None) -> tuple[str, int]:
        """Allow IP address in remote host iptables.

        Args:
            ip_address: IP address, CIDR network, or host to allow in iptables.

        Returns:
            Status message and command exit status code.

        Raises:
            SshManagerError: If the value is not a valid iptables address argument.
        """
        safe_ip = sanitize_ip_address(ip_address)
        self._create_ssh_client()
        add_rule = CON_ALLOW_IPADDRESS_RULE.format(safe_ip)
        check_rule = CON_CHECK_ALLOW_IPADDRESS_RULE.format(safe_ip)
        # In order to prevent from having a rule added more then once I check if the rule is there.
        check_status_code, check_output, check_error = self._run_command(check_rule)
        if check_status_code != 0:
            run_status_code, run_output, run_error = self._run_command(add_rule)
            self.client.close()
            if run_status_code == 0:
                return (
                    f"Successfully added rule to block '{ip_address}' via iptables",
                    run_status_code,
                )
            else:
                return (
                    f"Failed to add rule to block '{ip_address}' on remote machine",
                    run_status_code,
                )
        self.client.close()
        return (
            f"Already blocking '{ip_address}' on the remote machine",
            check_status_code,
        )

    def list_connections(self):
        """
        List connections in remote host
        :return: {list of strings}
        """
        self._create_ssh_client()
        status_code, output, error = self._run_command(CON_LIST_CONNECTIONS)
        # Using readlines in order to create a list of the the command that was ran
        netstat_result = output.readlines()[1:]
        # List of header columns
        header = " ".join(netstat_result[0].strip().split()).split()
        # Creates a list result values inside a list after the header
        connection_data = [
            s.strip().split(None, len(header) - 1) for s in netstat_result[1:]
        ]
        data_table = []
        for lines in connection_data:
            data_table.append(",".join(lines))
        data_table = [",".join(header)] + data_table
        self.client.close()
        return status_code, data_table, error

    def upload_file(self, file_blob, destination_file_path):
        """
        Upload file to remote host
        :param file_blob: {string} The file blob data in base64! to create in the remote host
        :param destination_file_path: {string}
        :return: {boolean}
        """
        sftp_client = self._create_sftp_client()
        try:
            file = base64.b64decode(file_blob)
            with sftp_client.file(destination_file_path, "w+") as remote_file:
                remote_file.write(file)
        finally:
            sftp_client.close()
            self.client.close()
        return True

    def execute_program(self, file_path):
        """
        Excute program in remote host
        :param file_path: {string} The path to the program in the remote host
        :return: {string} program output
        """
        self._create_ssh_client()
        status_code, output, error = self._run_command(file_path)
        self.client.close()
        return status_code, output, error

    def run_command(self, command):
        """
        Execute command in remote host
        :param command: {string} The command to run
        :return: {string} command output
        """
        self._create_ssh_client()
        status_code, output, error = self._run_command(command)
        self.client.close()
        return status_code, output, error


def create_ssh_manager(siemplify: SiemplifyAction) -> SshManager:
    """Build an SshManager from action parameters and integration configuration."""
    server = extract_action_param(
        siemplify, param_name="Remote Server", is_mandatory=True
    )
    username = extract_action_param(
        siemplify, param_name="Remote Username", is_mandatory=True
    )
    password = extract_action_param(
        siemplify,
        param_name="Remote Password",
        is_mandatory=True,
        remove_whitespaces=False,
    )
    port = extract_action_param(
        siemplify, param_name="Remote Port", input_type=int, default_value=22
    )
    known_hosts = extract_configuration_param(
        siemplify, provider_name="SSH", param_name="Known Hosts", default_value=""
    )
    return SshManager(
        server,
        username,
        password,
        port,
        known_hosts=known_hosts,
    )
