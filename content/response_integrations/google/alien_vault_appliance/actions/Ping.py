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
from soar_sdk.SiemplifyUtils import output_handler
from soar_sdk.SiemplifyAction import SiemplifyAction
from ..core.AlienVaultManager import AlienVaultManager, parse_verify_ssl


@output_handler
def main():
    siemplify = SiemplifyAction()
    configurations = siemplify.get_configuration("AlienVaultAppliance")
    server_address = configurations["Api Root"]
    username = configurations["Username"]
    password = configurations["Password"]
    verify_ssl = parse_verify_ssl(configurations.get("Verify SSL"))

    alienvault_manager = AlienVaultManager(
        server_address, username, password, use_ssl=verify_ssl
    )

    # If no exception occur - then connection is successful
    output_message = "Connected successfully."

    siemplify.end(output_message, "true")


if __name__ == "__main__":
    main()
