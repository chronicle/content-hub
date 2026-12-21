# Copyright 2026 VMRay GmbH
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
"""VMRay - Submit Hash (entity-driven)

Retrieves VMRay sample information for FILEHASH entities in the case (or
for hashes passed through the HASH parameter) and enriches the matching
entities with the VMRay verdict.
"""

from __future__ import annotations

# Import built-in libraries
import json

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

# Import Siemplify libraries
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import InsightType
from soar_sdk.SiemplifyUtils import construct_csv, output_handler

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import COMMON_ACTION_ERROR_MESSAGE, INTEGRATION_NAME, SUBMIT_HASH_SCRIPT_NAME, VERDICT, VMRayConfig
from ..core.utils_manager import csv_to_list, get_filehash_entities, get_hash_type_by_length
from ..core.vmray_api_manager import VMRay
from ..core.vmray_exceptions import NoEntitiesException


class HashTarget:
    """Represents one hash to process - either a real SOAR entity, or a raw
    value taken from the HASH action parameter (no entity to enrich)."""

    def __init__(self, raw_value, entity=None):
        self.raw_value = raw_value
        self.entity = entity
        self.hash_value = raw_value.strip().lower() if raw_value else raw_value

    @property
    def display_name(self):
        return getattr(self.entity, "identifier", self.entity) if self.entity else self.raw_value


def build_entity_table(sample_data):
    """Build the entity enrichment table content (TDD 4.8 table content)."""
    row = {
        "Sample ID": sample_data.get("sample_id"),
        "Verdict": sample_data.get("sample_verdict"),
        "VTI Score": sample_data.get("sample_vti_score"),
        "Severity": sample_data.get("sample_severity"),
        "MD5": sample_data.get("sample_md5hash"),
        "SHA1": sample_data.get("sample_sha1hash"),
        "SHA256": sample_data.get("sample_sha256hash"),
        "Classifications": ", ".join(sample_data.get("sample_classifications") or []),
        "Threat Names": ", ".join(sample_data.get("sample_threat_names") or []),
        "WebIF URL": sample_data.get("sample_webif_url"),
    }
    return construct_csv([row])


def prepare_hash_insight(hash_value, sample_data, raw_sample=None):
    """
    Build the Case Wall insight for one looked-up hash: verdict and VTI score,
    key facts, detections, hashes and a link to the sample in VMRay.

    :param hash_value: the hash that was looked up
    :param sample_data: dict as returned by VMRay.parse_sample_data()
    :param raw_sample: optional raw VMRay sample dict, used for the extra
        filename / type / created / child-count facts that parse_sample_data() drops
    :return: str HTML content
    """
    raw_sample = raw_sample or {}
    verdict = str(sample_data.get("sample_verdict") or "unknown").lower()
    severity = sample_data.get("sample_severity")
    child_ids = raw_sample.get("sample_child_sample_ids")

    return insight.card(
        insight.title("VMRay Hash Lookup", hash_value),
        insight.hero(
            verdict,
            sample_data.get("sample_vti_score"),
            "VTI Score",
            badges=[("Severity: %s" % severity, insight.verdict_color(severity))] if severity else None,
        ),
        insight.tiles([
            ("Type", raw_sample.get("sample_type")),
            ("Filename", raw_sample.get("sample_filename")),
            ("Created", raw_sample.get("sample_created")),
            ("Sample ID", sample_data.get("sample_id")),
            ("Child samples", len(child_ids) if child_ids else None),
        ]),
        insight.chips("Threat Names", sample_data.get("sample_threat_names"), "danger"),
        insight.chips("Classifications", sample_data.get("sample_classifications"), "neutral"),
        insight.hash_block([
            ("MD5", sample_data.get("sample_md5hash")),
            ("SHA1", sample_data.get("sample_sha1hash")),
            ("SHA256", sample_data.get("sample_sha256hash")),
        ]),
        insight.more_info(sample_data.get("sample_webif_url"), "View in VMRay"),
    )


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = SUBMIT_HASH_SCRIPT_NAME

    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # Initializing integration parameters
    api_key = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
    )
    url = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
    )
    ssl_verify = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Verify SSL", input_type=bool, is_mandatory=True, print_value=True
    )

    # Action specific parameter - optional, comma-separated hash values
    hash_param = siemplify.extract_action_param(param_name="Hash", input_type=str, is_mandatory=False, print_value=True)

    create_insight = siemplify.extract_action_param(
        param_name="Create Insight", input_type=bool, default_value=True, is_mandatory=False, print_value=True
    )

    VMRayConfig.API_KEY = api_key
    VMRayConfig.URL = url
    VMRayConfig.SSL_VERIFY = ssl_verify

    status = EXECUTION_STATE_FAILED
    result_value = False
    output_message = ""
    json_results = []

    successful = []
    not_found = []
    skipped = []
    failed = []
    insight_failed = []
    table_rows = []

    try:
        # Build the list of hash targets: HASH parameter takes precedence over entities in scope
        hash_values = csv_to_list(hash_param)

        if hash_values:
            targets = [HashTarget(value) for value in hash_values]
            siemplify.LOGGER.info("Running on %s hash value(s) from the 'Hash' parameter." % len(targets))
        else:
            filehash_entities = get_filehash_entities(siemplify)
            targets = [HashTarget(entity.identifier, entity=entity) for entity in filehash_entities]
            siemplify.LOGGER.info("Running on %s FILEHASH entity(ies) in scope." % len(targets))

        if not targets:
            raise NoEntitiesException(
                "No FILEHASH entities found in scope. Please run the action on FILEHASH "
                "entities or provide a value in 'HASH'."
            )

        siemplify.LOGGER.info("----------------- Main - Started -----------------")

        vmray = VMRay(siemplify.LOGGER, VMRayConfig)
        vmray.authenticate()
        vmray.healthcheck()

        enriched_entities = []

        for target in targets:
            hash_type = get_hash_type_by_length(target.hash_value)

            if not hash_type:
                skipped.append("%s (unsupported hash type)" % target.display_name)
                siemplify.LOGGER.info("Skipping %s - unsupported hash type." % target.display_name)
                continue

            try:
                samples = vmray.get_sample_by_hash(hash_type, target.hash_value)
            except Exception as err:
                failed.append("%s (error: %s)" % (target.display_name, err))
                siemplify.LOGGER.error("Error retrieving sample for %s: %s" % (target.display_name, err))
                continue

            if not samples:
                not_found.append(target.display_name)
                siemplify.LOGGER.info("Hash %s not found in VMRay." % target.display_name)
                continue

            sample_data = vmray.parse_sample_data(samples)
            json_results.append({"Entity": target.display_name, "EntityResult": {"sample": sample_data}})

            if create_insight:
                # One Case Wall insight per looked-up hash, so a playbook loop keeps
                # every result instead of only the latest one.
                raw_sample = samples[0] if isinstance(samples, list) and samples else samples
                try:
                    siemplify.create_case_insight(
                        triggered_by=INTEGRATION_NAME,
                        title="VMRay Hash Lookup - %s" % target.display_name,
                        content=prepare_hash_insight(target.display_name, sample_data, raw_sample),
                        entity_identifier=target.entity.identifier if target.entity else "",
                        severity=insight.insight_severity(sample_data.get("sample_verdict")),
                        insight_type=InsightType.General,
                    )
                except Exception as err:
                    insight_failed.append("%s (error: %s)" % (target.display_name, err))
                    siemplify.LOGGER.error("Failed to create insight for %s: %s" % (target.display_name, err))

            if target.entity:
                flattened_properties = {}
                for key, value in sample_data.items():
                    if isinstance(value, (list, tuple)):
                        value = ", ".join(str(item) for item in value)
                    elif value is None:
                        value = ""
                    flattened_properties["VMRay_%s" % key] = value
                target.entity.additional_properties.update(flattened_properties)
                target.entity.is_enriched = True
                if sample_data.get("sample_verdict") in (VERDICT.MALICIOUS, VERDICT.SUSPICIOUS):
                    target.entity.is_suspicious = True
                enriched_entities.append(target.entity)

                siemplify.result.add_entity_table(target.entity.identifier, build_entity_table(sample_data))
            else:
                # No SOAR entity to attach an entity table to (hash came from the
                # 'Hash' parameter) - collect a row for a general data table instead,
                # so the table view is still shown on the Case Wall.
                table_rows.append({
                    "Hash": target.display_name,
                    "Sample ID": sample_data.get("sample_id"),
                    "Verdict": sample_data.get("sample_verdict"),
                    "VTI Score": sample_data.get("sample_vti_score"),
                    "Severity": sample_data.get("sample_severity"),
                    "MD5": sample_data.get("sample_md5hash"),
                    "SHA1": sample_data.get("sample_sha1hash"),
                    "SHA256": sample_data.get("sample_sha256hash"),
                    "Classifications": ", ".join(sample_data.get("sample_classifications") or []),
                    "Threat Names": ", ".join(sample_data.get("sample_threat_names") or []),
                    "WebIF URL": sample_data.get("sample_webif_url"),
                })

            if sample_data.get("sample_webif_url"):
                siemplify.result.add_link("VMRay Sample - %s" % target.display_name, sample_data["sample_webif_url"])

            successful.append(target.display_name)
            siemplify.LOGGER.info("Successfully retrieved VMRay sample information for %s." % target.display_name)

        if enriched_entities:
            siemplify.update_entities(enriched_entities)

        if table_rows:
            siemplify.result.add_data_table("Hash Submission Results", construct_csv(table_rows))

        siemplify.result.add_result_json(json.dumps(json_results))

        output_lines = []
        if successful:
            output_lines.append(
                "Successfully retrieved VMRay sample information for the following entities: %s" % ", ".join(successful)
            )
        if not_found:
            output_lines.append("The following entities were not found in VMRay: %s" % ", ".join(not_found))
        if skipped:
            output_lines.append("The following entities were skipped: %s" % ", ".join(skipped))
        if failed:
            output_lines.append("The following entities failed: %s" % ", ".join(failed))
        if insight_failed:
            output_lines.append("WARNING: Failed to create the case insight for: %s" % ", ".join(insight_failed))

        not_processed = not_found + skipped + failed
        output_message = "\n".join(output_lines)

        status = EXECUTION_STATE_COMPLETED
        result_value = bool(successful)

        siemplify.LOGGER.info(
            "%s action finished. Success: %s, Not processed: %s"
            % (SUBMIT_HASH_SCRIPT_NAME, len(successful), len(not_processed))
        )

    except NoEntitiesException as err:
        status = EXECUTION_STATE_COMPLETED
        result_value = False
        output_message = str(err)
        siemplify.result.add_result_json(json.dumps(json_results))
        siemplify.LOGGER.info("%s: %s" % (SUBMIT_HASH_SCRIPT_NAME, err))

    except Exception as err:
        status = EXECUTION_STATE_FAILED
        result_value = False
        output_message = COMMON_ACTION_ERROR_MESSAGE % (SUBMIT_HASH_SCRIPT_NAME, err)
        siemplify.LOGGER.exception(err)

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(
        "\n  status: %s\n  result_value: %s\n  output_message: %s" % (status, result_value, output_message)
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
