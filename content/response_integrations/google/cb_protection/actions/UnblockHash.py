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
from soar_sdk.SiemplifyDataModel import EntityTypes
from soar_sdk.SiemplifyAction import SiemplifyAction
from ..core.CarbonBlackProtectionManager import CBProtectionManager, parse_verify_ssl


@output_handler
def main():
    siemplify = SiemplifyAction()
    configurations = siemplify.get_configuration("CBProtection")
    server_addr = configurations["Api Root"]
    api_key = configurations["Api Key"]
    verify_ssl = parse_verify_ssl(configurations.get("Verify SSL"))

    cb_protection = CBProtectionManager(server_addr, api_key, verify_ssl=verify_ssl)

    policies = siemplify.parameters.get("Policy Names", "").split(",")

    policy_ids = []

    for policy in policies:
        policy_ids.append(str(cb_protection.get_policy_by_name(policy).id))

    enriched_entities = []
    errors = ""

    for entity in siemplify.target_entities:
        try:
            if entity.entity_type == EntityTypes.FILEHASH:
                cb_protection.unban_hash(entity.identifier, policy_ids)
                enriched_entities.append(entity)
        except Exception as e:
            errors += f"Unable to unblock {entity.identifier}: \n{e}\n"
            continue

    if enriched_entities:
        entities_names = [entity.identifier for entity in enriched_entities]
        output_message = (
            "Carbon Black Protection - Unblock the following hashes\n"
            + "\n".join(entities_names)
        )
        output_message += "\nErrors:\n" + errors

        siemplify.update_entities(enriched_entities)

    else:
        output_message = "Carbon Black Protection - No suitable entities found.\n"
        output_message += errors

    siemplify.end(output_message, "true")


if __name__ == "__main__":
    main()
