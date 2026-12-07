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

from typing import TYPE_CHECKING

from TIPCommon.extraction import extract_configuration_param

from .constants import DEFAULT_MAX_RECORDS, INTEGRATION_NAME, INVALID_MAX_RECORDS_MSG, MAX_RECORDS_LIMIT
from .exceptions import SalesforceManagerError
from .SalesforceManager import SalesforceManager

if TYPE_CHECKING:
    from soar_sdk.SiemplifyAction import SiemplifyAction


def create_salesforce_manager(siemplify: SiemplifyAction) -> SalesforceManager:
    """Extract Salesforce integration configuration and initialize a SalesforceManager.

    Args:
        siemplify: Active Siemplify action instance.

    Returns:
        Configured SalesforceManager instance.

    """
    server_addr = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Api Root",
        input_type=str,
        is_mandatory=True,
        print_value=True,
    )
    username = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Username",
        input_type=str,
        is_mandatory=True,
        print_value=True,
    )
    password = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Password",
        input_type=str,
        is_mandatory=True,
        print_value=False,
        remove_whitespaces=False,
    )
    token = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Token",
        input_type=str,
        is_mandatory=True,
        print_value=False,
        remove_whitespaces=False,
    )
    verify_ssl = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Verify SSL",
        default_value=False,
        input_type=bool,
        is_mandatory=False,
        print_value=True,
    )
    return SalesforceManager(
        username,
        password,
        token,
        server_addr=server_addr,
        verify_ssl=verify_ssl,
    )


def parse_max_records(max_records: str | None) -> int:
    """Validate and normalize the "Max Records To Return" parameter.

    Args:
        max_records: Raw parameter value. None or blank returns DEFAULT_MAX_RECORDS.

    Returns:
        Validated integer within [1, MAX_RECORDS_LIMIT].

    Raises:
        SalesforceManagerError: If the value is not an integer within range.

    """
    if max_records is None or not max_records.strip():
        return DEFAULT_MAX_RECORDS

    try:
        limit = int(max_records.strip())
    except ValueError as err:
        raise SalesforceManagerError(INVALID_MAX_RECORDS_MSG) from err

    if not 1 <= limit <= MAX_RECORDS_LIMIT:
        raise SalesforceManagerError(INVALID_MAX_RECORDS_MSG)

    return limit
