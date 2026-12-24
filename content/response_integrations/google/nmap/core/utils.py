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

import ipaddress
import re
import shlex

from TIPCommon.transformation import convert_list_to_comma_string

from . import constants
from . import exceptions


def validate_ip_address(ips: list[str]) -> None:
    """Validates whether an IP address is valid.

    Args:
        ip(str): The IP address to validate.

    Raises:
        NmapValidationError: If the IP addresses is invalid.
    """
    if not ips:
        return

    invalid_ips = []
    for ip in ips:
        try:
            ipaddress.ip_address(ip.strip())
        except ValueError:
            invalid_ips.append(ip)

    if invalid_ips:
        raise exceptions.NmapValidationError(
            f"The following IP addresses are invalid: "
            f"{convert_list_to_comma_string(invalid_ips)}. "
            "Please provide valid IP addresses."
        )


def validate_nmap_root_required_options(options_string: str) -> None:
    """Validate if the provided Nmap options require root privileges.

    Args:
        options_string(str): The Nmap options string to validate for root privileges.

    Raises:
        NmapValidationError: If the Nmap options require root privileges.
    """
    if not options_string:
        return

    try:
        options: list[str] = shlex.split(options_string)
    except ValueError as err:
        raise exceptions.NmapValidationError(
            f"Malformed Nmap options string: {err}"
        ) from err

    root_required_options: list[str] = []
    for raw_opt in options:
        if not raw_opt.startswith("-"):
            continue
        opt = raw_opt.split("=", 1)[0]
        if opt in constants.NMAP_ROOT_REQUIRED_OPTIONS:
            if opt not in root_required_options:
                root_required_options.append(opt)
        elif opt.startswith("-s") and not opt.startswith("--") and len(opt) > 3:
            # Handle combined -s scan flags (e.g., '-sSV' -> '-sS') without
            # false-matching attached arguments like '-p1-65535' or '-iLScanList.txt'
            scan_modes = set(opt[2:])
            for restricted in constants.NMAP_ROOT_REQUIRED_OPTIONS:
                if (
                    restricted.startswith("-s")
                    and len(restricted) == 3
                    and restricted[2] in scan_modes
                    and restricted not in root_required_options
                ):
                    root_required_options.append(restricted)

    if root_required_options:
        raise exceptions.NmapValidationError(
            "The following options "
            f"'{convert_list_to_comma_string(root_required_options)}' "
            "requires root privileges and are not permitted for this scan."
        )

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def validate_nmap_target(target: str) -> str:
    """Validate that an Nmap target is a valid IP/CIDR or hostname and never a CLI flag."""
    if not target or not isinstance(target, str):
        raise exceptions.NmapValidationError("Nmap target must be a non-empty string.")
    cleaned = target.strip()
    if not cleaned or cleaned.startswith("-"):
        raise exceptions.NmapValidationError(
            f"Invalid Nmap target {target!r}: cannot be empty or start with '-'."
        )
    try:
        ipaddress.ip_network(cleaned, strict=False)
        return cleaned
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(cleaned):
        raise exceptions.NmapValidationError(
            f"Invalid Nmap hostname/domain target: {target!r}"
        )
    return cleaned
