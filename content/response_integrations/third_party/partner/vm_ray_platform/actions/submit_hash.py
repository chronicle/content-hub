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

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from soar_sdk.SiemplifyDataModel import InsightType
from soar_sdk.SiemplifyUtils import construct_csv
from TIPCommon.base.action import Action, ExecutionState

from ..core import insight_utils as insight
from ..core.conf import COMMON_ACTION_ERROR_MESSAGE, INTEGRATION_NAME, SUBMIT_HASH_SCRIPT_NAME, VERDICT, VMRayConfig
from ..core.utils_manager import csv_to_list, get_filehash_entities, get_hash_type_by_length
from ..core.vmray_api_manager import VMRay
from ..core.vmray_exceptions import NoEntitiesException

if TYPE_CHECKING:
    from TIPCommon.types import Entity, SingleJson


class HashTarget:
    """One hash to process: a real SOAR entity, or a raw value from the HASH parameter."""

    def __init__(self, raw_value: str, entity: Entity | None = None) -> None:
        """Store the raw value, the optional entity and the normalised hash."""
        self.raw_value = raw_value
        self.entity = entity
        self.hash_value = raw_value.strip().lower() if raw_value else raw_value

    @property
    def display_name(self) -> str:
        """Return the entity identifier, or the raw value when there is no entity."""
        return getattr(self.entity, "identifier", self.entity) if self.entity else self.raw_value


@dataclass
class _Lookup:
    """A successful lookup: the parsed sample data and the raw VMRay sample record."""

    sample_data: SingleJson
    raw_sample: object


@dataclass
class _Outcome:
    """Per-run collections used to build the output message and results."""

    successful: list[str] = field(default_factory=list)
    not_found: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    insight_failed: list[str] = field(default_factory=list)
    table_rows: list[SingleJson] = field(default_factory=list)
    json_results: list[SingleJson] = field(default_factory=list)
    enriched_entities: list[Entity] = field(default_factory=list)


def _sample_row(sample_data: SingleJson) -> SingleJson:
    """Build the common sample columns shared by the entity and data tables."""
    return {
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


def build_entity_table(sample_data: SingleJson) -> str:
    """Build the entity enrichment table content (TDD 4.8 table content)."""
    return construct_csv([_sample_row(sample_data)])


def prepare_hash_insight(hash_value: str, sample_data: SingleJson, raw_sample: SingleJson | None = None) -> str:
    """Build the Case Wall insight HTML for one looked-up hash.

    Args:
        hash_value: The hash that was looked up.
        sample_data: Dict as returned by VMRay.parse_sample_data().
        raw_sample: Optional raw VMRay sample dict, used for the extra filename,
            type, created and child-count facts that parse_sample_data() drops.

    Returns:
        The HTML content of the insight.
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
            insight.HeroOptions(
                score_label="VTI Score",
                badges=[("Severity: %s" % severity, insight.verdict_color(severity))] if severity else None,
            ),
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


def _flatten_properties(sample_data: SingleJson) -> SingleJson:
    """Flatten the parsed sample data into VMRay_-prefixed entity properties."""
    flattened: SingleJson = {}
    for key, value in sample_data.items():
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(item) for item in value)
        elif value is None:
            value = ""
        flattened["VMRay_%s" % key] = value
    return flattened


class SubmitHash(Action):
    """Look up hashes in VMRay and enrich the matching entities."""

    def __init__(self) -> None:
        """Initialise the action with its script name."""
        super().__init__(SUBMIT_HASH_SCRIPT_NAME)
        self.hash_param: str | None = None
        self.create_insight: bool = True

    def _extract_action_parameters(self) -> None:
        """Read the integration and action parameters."""
        soar = self.soar_action
        api_key = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
        )
        url = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
        )
        ssl_verify = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME,
            param_name="Verify SSL",
            input_type=bool,
            is_mandatory=True,
            print_value=True,
        )
        self.hash_param = soar.extract_action_param(
            param_name="Hash", input_type=str, is_mandatory=False, print_value=True
        )
        self.create_insight = soar.extract_action_param(
            param_name="Create Insight", input_type=bool, default_value=True, is_mandatory=False, print_value=True
        )
        VMRayConfig.API_KEY = api_key
        VMRayConfig.URL = url
        VMRayConfig.SSL_VERIFY = ssl_verify

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Look up every target hash and report the outcome as the action result."""
        outcome = _Outcome()
        try:
            self._run(outcome)
        except NoEntitiesException as err:
            self.execution_state = ExecutionState.COMPLETED
            self.result_value = False
            self.output_message = str(err)
            self.soar_action.result.add_result_json(json.dumps(outcome.json_results))
            self.logger.info("%s: %s" % (SUBMIT_HASH_SCRIPT_NAME, err))
        except Exception as err:
            self.execution_state = ExecutionState.FAILED
            self.result_value = False
            self.output_message = COMMON_ACTION_ERROR_MESSAGE % (SUBMIT_HASH_SCRIPT_NAME, err)
            self.logger.exception(err)

    def _run(self, outcome: _Outcome) -> None:
        """Resolve targets, process each one and publish the results."""
        targets = self._build_targets()
        self.api_client.authenticate()
        self.api_client.healthcheck()

        for target in targets:
            self._process_target(target, outcome)

        if outcome.enriched_entities:
            self.soar_action.update_entities(outcome.enriched_entities)
        if outcome.table_rows:
            self.soar_action.result.add_data_table("Hash Submission Results", construct_csv(outcome.table_rows))
        self.soar_action.result.add_result_json(json.dumps(outcome.json_results))

        self.output_message = self._build_message(outcome)
        self.execution_state = ExecutionState.COMPLETED
        self.result_value = bool(outcome.successful)
        not_processed = outcome.not_found + outcome.skipped + outcome.failed
        self.logger.info(
            "%s action finished. Success: %s, Not processed: %s"
            % (SUBMIT_HASH_SCRIPT_NAME, len(outcome.successful), len(not_processed))
        )

    def _build_targets(self) -> list[HashTarget]:
        """Build the hash targets: the HASH parameter takes precedence over entities."""
        hash_values = csv_to_list(self.hash_param)
        if hash_values:
            targets = [HashTarget(value) for value in hash_values]
            self.logger.info("Running on %s hash value(s) from the 'Hash' parameter." % len(targets))
        else:
            filehash_entities = get_filehash_entities(self.soar_action)
            targets = [HashTarget(entity.identifier, entity=entity) for entity in filehash_entities]
            self.logger.info("Running on %s FILEHASH entity(ies) in scope." % len(targets))

        if not targets:
            raise NoEntitiesException(
                "No FILEHASH entities found in scope. Please run the action on FILEHASH "
                "entities or provide a value in 'HASH'."
            )
        return targets

    def _process_target(self, target: HashTarget, outcome: _Outcome) -> None:
        """Look up one hash and record its result in the outcome."""
        name = target.display_name
        hash_type = get_hash_type_by_length(target.hash_value)
        if not hash_type:
            outcome.skipped.append("%s (unsupported hash type)" % name)
            self.logger.info("Skipping %s - unsupported hash type." % name)
            return

        try:
            samples = self.api_client.get_sample_by_hash(hash_type, target.hash_value)
        except Exception as err:
            outcome.failed.append("%s (error: %s)" % (name, err))
            self.logger.error("Error retrieving sample for %s: %s" % (name, err))
            return

        if not samples:
            outcome.not_found.append(name)
            self.logger.info("Hash %s not found in VMRay." % name)
            return

        sample_data = self.api_client.parse_sample_data(samples)
        outcome.json_results.append({"Entity": name, "EntityResult": {"sample": sample_data}})

        if self.create_insight:
            raw_sample = samples[0] if isinstance(samples, list) and samples else samples
            self._create_insight(target, _Lookup(sample_data, raw_sample), outcome)

        self._record_sample(target, sample_data, outcome)

        if sample_data.get("sample_webif_url"):
            self.soar_action.result.add_link("VMRay Sample - %s" % name, sample_data["sample_webif_url"])

        outcome.successful.append(name)
        self.logger.info("Successfully retrieved VMRay sample information for %s." % name)

    def _create_insight(self, target: HashTarget, lookup: _Lookup, outcome: _Outcome) -> None:
        """Create one Case Wall insight per looked-up hash."""
        name = target.display_name
        sample_data = lookup.sample_data
        try:
            self.soar_action.create_case_insight(
                triggered_by=INTEGRATION_NAME,
                title="VMRay Hash Lookup - %s" % name,
                content=prepare_hash_insight(name, sample_data, lookup.raw_sample),
                entity_identifier=target.entity.identifier if target.entity else "",
                severity=insight.insight_severity(sample_data.get("sample_verdict")),
                insight_type=InsightType.General,
            )
        except Exception as err:
            outcome.insight_failed.append("%s (error: %s)" % (name, err))
            self.logger.error("Failed to create insight for %s: %s" % (name, err))

    def _record_sample(self, target: HashTarget, sample_data: SingleJson, outcome: _Outcome) -> None:
        """Enrich the entity and add its table, or collect a data-table row."""
        entity = target.entity
        if entity:
            entity.additional_properties.update(_flatten_properties(sample_data))
            entity.is_enriched = True
            if sample_data.get("sample_verdict") in (VERDICT.MALICIOUS, VERDICT.SUSPICIOUS):
                entity.is_suspicious = True
            outcome.enriched_entities.append(entity)
            self.soar_action.result.add_entity_table(entity.identifier, build_entity_table(sample_data))
        else:
            # No SOAR entity (hash came from the 'Hash' parameter): use a general data table.
            outcome.table_rows.append({"Hash": target.display_name, **_sample_row(sample_data)})

    @staticmethod
    def _build_message(outcome: _Outcome) -> str:
        """Build the output message from the outcome collections."""
        lines: list[str] = []
        if outcome.successful:
            lines.append(
                "Successfully retrieved VMRay sample information for the following entities: %s"
                % ", ".join(outcome.successful)
            )
        if outcome.not_found:
            lines.append("The following entities were not found in VMRay: %s" % ", ".join(outcome.not_found))
        if outcome.skipped:
            lines.append("The following entities were skipped: %s" % ", ".join(outcome.skipped))
        if outcome.failed:
            lines.append("The following entities failed: %s" % ", ".join(outcome.failed))
        if outcome.insight_failed:
            lines.append("WARNING: Failed to create the case insight for: %s" % ", ".join(outcome.insight_failed))
        return "\n".join(lines)


def main() -> None:
    """Run the Submit Hash action."""
    SubmitHash().run()


if __name__ == "__main__":
    main()
