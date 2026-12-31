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
from soar_sdk.SiemplifyUtils import (
    output_handler,
    unix_now,
    convert_unixtime_to_datetime,
    convert_dict_to_json_result_dict,
)
from soar_sdk.SiemplifyAction import SiemplifyAction
from TIPCommon import extract_configuration_param
from ..core.DigitalShadowsManager import DigitalShadowsManager, DigitalShadowsException
from soar_sdk.ScriptResult import (
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_FAILED,
    EXECUTION_STATE_TIMEDOUT,
)
from soar_sdk.SiemplifyDataModel import EntityTypes

# =====================================
#             CONSTANTS               #
# =====================================
INTEGRATION_NAME = "DigitalShadows"
SCRIPT_NAME = "DigitalShadows - EnrichUrl"


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # INIT INTEGRATION CONFIGURATION:
    api_key = extract_configuration_param(
        siemplify, provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str
    )

    api_secret = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Api Secret",
        input_type=str,
    )

    verify_ssl: bool = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Verify SSL",
        is_mandatory=False,
        input_type=bool,
        default_value=True,
        print_value=True,
    )

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    successful_entities = []
    failed_entities = []
    output_message = ""
    status = EXECUTION_STATE_COMPLETED
    result_value = "true"
    json_results = {}
    try:
        manager = DigitalShadowsManager(api_key, api_secret, verify_ssl=verify_ssl)
        target_entities = [
            entity
            for entity in siemplify.target_entities
            if entity.entity_type == EntityTypes.URL
        ]

        if target_entities:
            for entity in target_entities:
                if unix_now() >= siemplify.execution_deadline_unix_time_ms:
                    siemplify.LOGGER.error(
                        f"Timed out. execution deadline ({convert_unixtime_to_datetime(siemplify.execution_deadline_unix_time_ms)}) has passed"
                    )
                    status = EXECUTION_STATE_TIMEDOUT
                    break
                try:
                    url_obj = manager.enrich_url(entity.identifier)
                    if url_obj.raw_data.get("content"):
                        successful_entities.append(entity)
                        json_results[entity.identifier] = url_obj.to_json()
                        ## enrich the entity
                        siemplify.result.add_entity_table(
                            entity.identifier, url_obj.to_csv()
                        )
                        siemplify.result.add_entity_link(
                            entity.identifier, url_obj.link
                        )
                        entity.additional_properties.update(
                            url_obj.to_enrichment_data()
                        )
                        entity.is_enriched = True
                        ## end enrichment
                        siemplify.LOGGER.info(
                            f"Finished processing for entity {entity.identifier}"
                        )
                    else:
                        failed_entities.append(entity.identifier)
                except DigitalShadowsException as e:
                    failed_entities.append(entity.identifier)
                    siemplify.LOGGER.error(
                        f"Failed processing entity {entity.identifier}. Error: {e}"
                    )
            if successful_entities:
                siemplify.update_entities(successful_entities)
                siemplify.result.add_result_json(
                    convert_dict_to_json_result_dict(json_results)
                )
                output_message += "Successfully enriched URLs:\n {0}\n".format(
                    "\n   ".join([entity.identifier for entity in successful_entities])
                )
                result_value = "true"
            else:
                siemplify.LOGGER.info("\n No entities were processed.")
                output_message += "No entities were processed.\n"
                result_value = "false"
            if failed_entities:
                output_message += "Failed to enrich URLs:\n {0}".format(
                    "\n".join(failed_entities)
                )
        else:
            output_message = "No suitable entities found.\n"
            result_value = "false"

    except Exception as e:
        siemplify.LOGGER.error(f"General error performing action {SCRIPT_NAME}")
        siemplify.LOGGER.exception(e)
        status = EXECUTION_STATE_FAILED
        result_value = "false"
        output_message = f"Error executing action 'Enrich URL'. Reason: {e}"

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(
        f"\n  status: {status}\n  result_value: {result_value}\n  output_message: {output_message}"
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
