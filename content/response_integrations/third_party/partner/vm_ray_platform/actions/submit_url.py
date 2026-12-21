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
"""VMRay - Submit URL (entity-driven, asynchronous)

Submits URL entities in the case (or URLs passed through the URL
parameter) to VMRay Analyzer, waits for each analysis to finish, and
enriches the matching entities with the submission verdict.
"""

from __future__ import annotations

# Import built-in libraries
import json
import sys
import time
from html import escape
from typing import TYPE_CHECKING

# Import Siemplify libraries
from soar_sdk.SiemplifyDataModel import InsightType
from soar_sdk.SiemplifyUtils import construct_csv
from TIPCommon.base.action import Action, ExecutionState

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import (
    ANALYZER_MODE,
    COMMON_ACTION_ERROR_MESSAGE,
    INTEGRATION_NAME,
    SUBMIT_URL_SCRIPT_NAME,
    VERDICT,
    VMRayConfig,
)
from ..core.utils_manager import csv_to_list, get_url_entities, validate_optional_integer_param
from ..core.vmray_api_manager import VMRay
from ..core.vmray_exceptions import InvalidAnalyzerModeException, InvalidIntegerException, NoEntitiesException

if TYPE_CHECKING:
    from soar_sdk.SiemplifyAction import SiemplifyAction
    from TIPCommon.types import Entity, SingleJson

SUPPORTED_ANALYZER_MODES: tuple[str, ...] = (
    ANALYZER_MODE.REPUTATION,
    ANALYZER_MODE.REPUTATION_STATIC,
    ANALYZER_MODE.REPUTATION_STATIC_DYNAMIC,
    ANALYZER_MODE.STATIC_DYNAMIC,
    ANALYZER_MODE.STATIC,
)

# Extra buffer (seconds) added on top of the VMRay analysis timeout before this
# action gives up polling an individual submission and reports it as timed out.
POLL_TIMEOUT_BUFFER_SECONDS: int = 60


def get_original_identifier(entity: Entity) -> str:
    """Return the entity identifier in its original casing.

    Some SOAR entity types normalize URLs to uppercase on ingestion; if that
    happened, the original value is preserved under the 'OriginalIdentifier'
    additional property.
    """
    if entity.additional_properties and entity.additional_properties.get("OriginalIdentifier"):
        return entity.additional_properties.get("OriginalIdentifier")
    return entity.identifier


def build_url_targets(siemplify: SiemplifyAction, url_param: str | None) -> tuple[list[str], dict[str, Entity | None]]:
    """Build the ordered, de-duplicated URLs to process and their SOAR entities.

    Returns:
        The ordered list of URLs and a dict mapping each URL to its entity (or None).
    """
    entity_map: dict[str, Entity | None] = {}
    ordered_urls: list[str] = []

    raw_values = csv_to_list(url_param)

    if raw_values:
        for value in raw_values:
            if value not in entity_map:
                entity_map[value] = None
                ordered_urls.append(value)
        return ordered_urls, entity_map

    for entity in get_url_entities(siemplify):
        value = get_original_identifier(entity).strip()
        if value not in entity_map:
            entity_map[value] = entity
            ordered_urls.append(value)
        elif entity_map[value] is None:
            entity_map[value] = entity

    return ordered_urls, entity_map


def build_table_rows(url_states: dict[str, SingleJson]) -> list[SingleJson]:
    """Build the data-table rows describing every URL submission."""
    rows: list[SingleJson] = []
    for url, state in url_states.items():
        rows.append({
            "URL": url,
            "Submission ID": state.get("submission_id"),
            "Sample ID": state.get("sample_id"),
            "Status": state.get("status"),
            "Verdict": state.get("verdict"),
            "Severity": state.get("severity"),
            "Score": state.get("score"),
            "WebIF URL": state.get("webif_url"),
        })
    return rows


def _failed_state() -> SingleJson:
    """Return the state of a URL whose submission could not be started."""
    return {"finished": True, "failed": True, "status": "failed", "reason": "submission failed"}


def start_submissions(siemplify: SiemplifyAction, vmray: VMRay, ordered_urls: list[str]) -> dict[str, SingleJson]:
    """Submit every URL to VMRay (first run only).

    Returns:
        A dict mapping each URL to its state dict.
    """
    url_states: dict[str, SingleJson] = {}

    for url in ordered_urls:
        try:
            submission = vmray.submit_url(url)
            if submission is not None:
                url_states[url] = {
                    "submission_id": submission["submission_id"],
                    "sample_id": submission["sample_id"],
                    "finished": False,
                    "failed": False,
                    "status": "in_progress",
                    "reason": None,
                }
                siemplify.LOGGER.info(f"URL {url} submitted to VMRay (submission_id={submission['submission_id']}).")
            else:
                url_states[url] = _failed_state()
                siemplify.LOGGER.error(f"Submission failed for URL {url}.")
        except Exception as err:
            url_states[url] = _failed_state()
            siemplify.LOGGER.error(f"Submission failed for URL {url}. Error: {err}")

    return url_states


def _apply_poll_result(state: SingleJson, result: SingleJson) -> None:
    """Store a finished submission's verdict details on its state dict."""
    state["finished"] = True
    state["failed"] = False
    state["status"] = result.get("submission_status", "success")
    state["verdict"] = result.get("submission_verdict")
    state["severity"] = result.get("submission_severity")
    state["score"] = result.get("submission_score")
    state["webif_url"] = result.get("submission_webif_url")


def poll_submissions(siemplify: SiemplifyAction, vmray: VMRay, polling: tuple[dict[str, SingleJson], float]) -> bool:
    """Poll every pending submission once, updating the state dicts in place.

    Args:
        siemplify: The SOAR action object.
        vmray: The VMRay API manager.
        polling: The URL states and the deadline (epoch seconds) after which
            an unfinished submission is reported as timed out.

    Returns:
        True if all submissions have reached a terminal state.
    """
    url_states, poll_deadline = polling
    all_done = True

    for url, state in url_states.items():
        if state.get("finished"):
            continue

        submission_id = state["submission_id"]

        # is_submission_finished() already swallows and logs its own
        # exceptions, returning (None, None) when the check itself fails
        # (treated the same as "still running" until the poll deadline).
        finished, result = vmray.is_submission_finished(submission_id)

        if finished:
            _apply_poll_result(state, result)
            siemplify.LOGGER.info(f"Submission {submission_id} (URL {url}) finished.")
        elif time.time() > poll_deadline:
            state["finished"] = True
            state["failed"] = True
            state["status"] = "timed out"
            state["reason"] = "timed out"
            siemplify.LOGGER.error(f"Submission {submission_id} (URL {url}) timed out.")
        else:
            all_done = False
            siemplify.LOGGER.info(f"Submission {submission_id} (URL {url}) is still running.")

    return all_done


def prepare_url_insight(
    url: str,
    state: SingleJson,
    extras: tuple[SingleJson | None, object] = (None, None),
) -> str:
    """
    Build the Case Wall insight for one submitted URL: verdict and score, the
    sample's type / created time / hashes, detections, the analyses that ran and a
    link to VMRay. A failed or timed-out submission gets an alert block with the
    real reason instead of a verdict.

    :param url: the submitted URL
    :param state: per-URL state dict built by start_submissions()/poll_submissions()
    :param extras: (sample, analyses): the optional dict from insight.sample_facts() (empty
        when the lookup failed) and the optional raw analysis list from
        VMRay.get_submission_analyses()
    :return: HTML content
    """
    sample, analyses = extras
    sample = sample or {}
    ids = [("Submission ID", state.get("submission_id")), ("Sample ID", state.get("sample_id"))]

    if state.get("failed"):
        return _failed_url_insight(url, state, ids)

    verdict = str(state.get("verdict") or "unknown").lower()
    severity = state.get("severity")
    parts = [
        insight.title("VMRay URL Submission", url),
        insight.hero(
            verdict,
            state.get("score"),
            insight.HeroOptions(
                score_label="Score",
                badges=[(f"Severity: {severity}", insight.verdict_color(severity))] if severity else None,
            ),
        ),
        insight.tiles(
            [("Type", sample.get("type")), ("Created", sample.get("created")), ("Status", state.get("status"))] + ids
        ),
    ]
    if sample:
        parts.extend(_sample_detail_parts(sample))
    parts.extend(_analyses_parts(analyses))
    parts.append(insight.more_info(state.get("webif_url"), "View in VMRay"))
    return insight.card(*parts)


def _failed_url_insight(url: str, state: SingleJson, ids: list[tuple[str, object]]) -> str:
    """Build the alert-style insight of a failed or timed-out URL submission."""
    outcome = "timed_out" if state.get("status") == "timed out" else "failed"
    return insight.card(
        insight.title("VMRay URL Submission", url),
        insight.hero(outcome, options=insight.HeroOptions(verdict_label="Submission Status")),
        insight.error_banner("VMRay could not analyse this URL", state.get("reason") or "submission failed"),
        insight.tiles(ids),
        insight.more_info(state.get("webif_url"), "View in VMRay"),
    )


def _sample_detail_parts(sample: SingleJson) -> list[str]:
    """Threat names, classifications and hashes blocks of the sample."""
    return [
        insight.chips("Threat Names", sample.get("threat_names"), "danger"),
        insight.chips("Classifications", sample.get("classifications"), "neutral"),
        insight.hash_block([
            ("MD5", sample.get("md5")),
            ("SHA1", sample.get("sha1")),
            ("SHA256", sample.get("sha256")),
        ]),
    ]


def _analyses_parts(analyses: object) -> list[str]:
    """Title and table of the (at most 10) analyses; empty when there are none."""
    analysis_list = analyses.get("data") if isinstance(analyses, dict) else analyses
    if not analysis_list:
        return []
    return [
        insight.section_title(f"Analyses ({len(analysis_list)})"),
        insight.data_table(
            ["Analysis", "Created", "Verdict"],
            [
                [
                    escape(str(item.get("analysis_analyzer_name") or "analysis")),
                    escape(str(item.get("analysis_created") or "-")),
                    insight.verdict_text(item.get("analysis_verdict")),
                ]
                for item in analysis_list[:10]
            ],
        ),
    ]


def _json_entry(url: str, state: SingleJson) -> SingleJson:
    """Build the JSON result entry of one URL."""
    return {
        "Entity": url,
        "EntityResult": {
            "is_finished": bool(state.get("finished")),
            "submission_id": state.get("submission_id"),
            "sample_id": state.get("sample_id"),
            "verdict": state.get("verdict"),
            "severity": state.get("severity"),
            "score": state.get("score"),
            "submission_status": state.get("status"),
            "webif_url": state.get("webif_url"),
        },
    }


def _enrich_entity(entity: Entity, state: SingleJson) -> None:
    """Write the VMRay submission details onto the entity."""
    entity.additional_properties.update({
        "VMRay_submission_id": state.get("submission_id"),
        "VMRay_sample_id": state.get("sample_id"),
        "VMRay_verdict": state.get("verdict"),
        "VMRay_severity": state.get("severity"),
        "VMRay_score": state.get("score"),
        "VMRay_webif_url": state.get("webif_url"),
    })
    entity.is_enriched = True
    if state.get("verdict") in (VERDICT.MALICIOUS, VERDICT.SUSPICIOUS):
        entity.is_suspicious = True


class _Outcome:
    """Accumulates the per-URL results used to build the final message."""

    def __init__(self) -> None:
        self.json_results: list[SingleJson] = []
        self.finished_urls: list[str] = []
        self.not_processed_urls: list[str] = []
        self.enriched_entities: list[Entity] = []
        self.insight_failed: list[str] = []


class SubmitUrl(Action):
    """Submit URLs to VMRay Analyzer, wait for the analyses and enrich the URL entities."""

    def __init__(self, is_first_run: bool = True) -> None:
        super().__init__(SUBMIT_URL_SCRIPT_NAME)
        self._is_first_run = is_first_run
        self.url_param: str | None = None
        self.submission_comment: str | None = None
        self.tags_param: str | None = None
        self.analysis_timeout_param: str | None = None
        self.analyzer_mode_param: str | None = None
        self.create_insight: bool = True
        self.analysis_timeout: int | None = None
        self.ordered_urls: list[str] = []
        self.entity_map: dict[str, Entity | None] = {}
        self.url_states: dict[str, SingleJson] = {}
        self.state_blob: SingleJson = {}

    def _extract_action_parameters(self) -> None:
        """Read the integration and action parameters."""
        soar = self.soar_action
        VMRayConfig.API_KEY = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
        )
        VMRayConfig.URL = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
        )
        VMRayConfig.SSL_VERIFY = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME,
            param_name="Verify SSL",
            input_type=bool,
            is_mandatory=True,
            print_value=True,
        )
        self.url_param = soar.extract_action_param(
            param_name="URL", input_type=str, is_mandatory=False, print_value=True
        )
        self.submission_comment = soar.extract_action_param(
            param_name="Submission Comment", input_type=str, is_mandatory=False, print_value=True
        )
        self.tags_param = soar.extract_action_param(
            param_name="Tags", input_type=str, is_mandatory=False, print_value=True
        )
        self.analysis_timeout_param = soar.extract_action_param(
            param_name="Analysis Timeout", input_type=str, is_mandatory=False, print_value=True
        )
        self.analyzer_mode_param = soar.extract_action_param(
            param_name="Analyzer Mode", input_type=str, is_mandatory=False, print_value=True
        )
        self.create_insight = soar.extract_action_param(
            param_name="Create Insight", input_type=bool, default_value=True, is_mandatory=False, print_value=True
        )

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Submit or poll the URLs and set the action outcome."""
        self.execution_state = ExecutionState.IN_PROGRESS
        self.result_value = False
        self.output_message = ""
        try:
            self._apply_settings()
            self.api_client.authenticate()
            self.api_client.healthcheck()
            if self.is_first_run:
                self._start()
            else:
                self._continue()
            self._conclude()
        except (InvalidIntegerException, InvalidAnalyzerModeException) as err:
            self.execution_state = ExecutionState.FAILED
            self.result_value = False
            self.output_message = str(err)
            self.logger.error(f"{SUBMIT_URL_SCRIPT_NAME} action failed. Reason: {err}")
        except NoEntitiesException as err:
            self.execution_state = ExecutionState.COMPLETED
            self.result_value = False
            self.output_message = str(err)
            self.soar_action.result.add_result_json(json.dumps([]))
            self.logger.info(f"{SUBMIT_URL_SCRIPT_NAME}: {err}")
        except Exception as err:
            self.execution_state = ExecutionState.FAILED
            self.result_value = False
            self.output_message = COMMON_ACTION_ERROR_MESSAGE % (SUBMIT_URL_SCRIPT_NAME, err)
            self.logger.exception(err)

    def _apply_settings(self) -> None:
        """Validate the submission settings and store them in the shared configuration."""
        if self.submission_comment and self.submission_comment.strip():
            VMRayConfig.SUBMISSION_COMMENT = self.submission_comment.strip()

        tags = csv_to_list(self.tags_param)
        if tags:
            VMRayConfig.SUBMISSION_TAGS = tags

        self.analysis_timeout = validate_optional_integer_param(
            self.analysis_timeout_param, "Analysis Timeout", min_value=1
        )
        if self.analysis_timeout is None:
            self.analysis_timeout = VMRayConfig.ANALYSIS_TIMEOUT
        else:
            VMRayConfig.ANALYSIS_TIMEOUT = self.analysis_timeout

        if self.analyzer_mode_param and self.analyzer_mode_param.strip():
            analyzer_mode = self.analyzer_mode_param.strip()
            if analyzer_mode not in SUPPORTED_ANALYZER_MODES:
                raise InvalidAnalyzerModeException(
                    f"Invalid value for 'Analyzer Mode'. Supported values are: {', '.join(SUPPORTED_ANALYZER_MODES)}"
                )
            VMRayConfig.ANALYZER_MODE = analyzer_mode

    def _start(self) -> None:
        """First run: resolve the URL targets and submit them all."""
        self.ordered_urls, self.entity_map = build_url_targets(self.soar_action, self.url_param)

        if not self.ordered_urls:
            raise NoEntitiesException(
                "No URL entities found in scope. Please run the action on URL entities or provide a value in 'URL'."
            )

        self.url_states = start_submissions(self.soar_action, self.api_client, self.ordered_urls)

        self.state_blob = {
            "ordered_urls": self.ordered_urls,
            "entity_identifiers": {
                url: (entity.identifier if entity else None) for url, entity in self.entity_map.items()
            },
            "url_states": self.url_states,
            "started_at": time.time(),
            "analysis_timeout": self.analysis_timeout,
        }

    def _continue(self) -> None:
        """Continuation run: restore the saved state and poll the pending submissions."""
        # 'additional_data' is the state the platform hands back to an in-progress async
        # action; it is intentionally not declared in the YAML.
        additional_data = self.soar_action.extract_action_param(param_name="additional_data", default_value="{}")
        self.state_blob = json.loads(additional_data)
        self.ordered_urls = self.state_blob["ordered_urls"]
        self.url_states = self.state_blob["url_states"]

        # Re-resolve entity objects for this run (entity refs aren't preserved across runs)
        current_entities = {get_original_identifier(e).strip(): e for e in get_url_entities(self.soar_action)}
        self.entity_map = {url: current_entities.get(url) for url in self.ordered_urls}

        poll_deadline = (
            self.state_blob["started_at"] + self.state_blob["analysis_timeout"] + POLL_TIMEOUT_BUFFER_SECONDS
        )
        poll_submissions(self.soar_action, self.api_client, (self.url_states, poll_deadline))

    def _conclude(self) -> None:
        """Finalize when every URL is done, otherwise keep waiting."""
        all_done = all(state.get("finished") for state in self.url_states.values())

        if all_done:
            self._finalize_results()
            self.execution_state = ExecutionState.COMPLETED
        else:
            pending = [u for u, s in self.url_states.items() if not s.get("finished")]
            self.output_message = f"Waiting for VMRay analysis to finish for the following URLs: {', '.join(pending)}"
            # The in-progress state blob is a JSON string; the base class' result_value
            # setter only accepts bools, so set the backing attribute directly.
            self._result_value = json.dumps(self.state_blob)
            self.execution_state = ExecutionState.IN_PROGRESS

    def _lookup_extras(self, url: str, state: SingleJson) -> tuple[SingleJson, object]:
        """Fetch the sample facts and analyses used to enrich the insight."""
        sample: SingleJson = {}
        analyses = None
        if not state.get("failed"):
            # One sample lookup + one analyses lookup for the extra fields; the insight
            # is still created with what we have if either lookup fails.
            try:
                sample = insight.sample_facts(self.api_client.get_sample(state["sample_id"], sample_id=True))
                analyses = self.api_client.get_submission_analyses(state["submission_id"])
            except Exception as err:
                self.soar_action.LOGGER.error(f"Extra lookups for {url} failed: {err}")
        return sample, analyses

    def _create_insight(self, url: str, state: SingleJson, outcome: _Outcome) -> None:
        """Create the Case Wall insight of one URL (success or failure)."""
        siemplify = self.soar_action
        entity = self.entity_map.get(url)
        # One insight per URL (success or failure), so a failure reason is visible on the Case Wall.
        extras = self._lookup_extras(url, state)
        try:
            siemplify.create_case_insight(
                triggered_by=INTEGRATION_NAME,
                title=f"VMRay URL Submission - {url}",
                content=prepare_url_insight(url, state, extras),
                entity_identifier=entity.identifier if entity is not None else "",
                severity=insight.insight_severity("failed" if state.get("failed") else state.get("verdict")),
                insight_type=InsightType.General,
            )
        except Exception as err:
            outcome.insight_failed.append(f"{url} (error: {err})")
            siemplify.LOGGER.error(f"Failed to create insight for {url}: {err}")

    def _process_url(self, url: str, outcome: _Outcome) -> None:
        """Record, enrich and link the result of one URL."""
        state = self.url_states[url]
        outcome.json_results.append(_json_entry(url, state))

        if self.create_insight:
            self._create_insight(url, state, outcome)

        if state.get("failed"):
            reason = state.get("reason") or "submission failed"
            outcome.not_processed_urls.append(f"{url} ({reason})")
            return

        outcome.finished_urls.append(url)

        entity = self.entity_map.get(url)
        if entity is not None:
            _enrich_entity(entity, state)
            outcome.enriched_entities.append(entity)

        if state.get("webif_url"):
            self.soar_action.result.add_link(f"VMRay Sample - {url}", state["webif_url"])

    def _finalize_results(self) -> None:
        """Enrich entities, build the JSON/table output and the Case Wall message."""
        siemplify = self.soar_action
        outcome = _Outcome()

        for url in self.ordered_urls:
            self._process_url(url, outcome)

        if outcome.enriched_entities:
            siemplify.update_entities(outcome.enriched_entities)

        table_rows = build_table_rows(self.url_states)
        if table_rows:
            siemplify.result.add_data_table("Submission Results", construct_csv(table_rows))

        siemplify.result.add_result_json(json.dumps(outcome.json_results))

        output_lines: list[str] = []
        if outcome.finished_urls:
            output_lines.append(
                "Successfully retrieved VMRay submission results for the following URLs: "
                + ", ".join(outcome.finished_urls)
            )
        if outcome.not_processed_urls:
            output_lines.append(
                "Could not retrieve VMRay submission results for the following URLs: "
                + ", ".join(outcome.not_processed_urls)
            )
        if outcome.insight_failed:
            output_lines.append("WARNING: Failed to create the case insight for: " + ", ".join(outcome.insight_failed))

        self.output_message = "\n".join(output_lines)
        self.result_value = bool(outcome.finished_urls)


def main(is_first_run: bool = True) -> None:
    """Run the Submit URL action."""
    SubmitUrl(is_first_run).run()


if __name__ == "__main__":
    main(len(sys.argv) < 3 or sys.argv[2].lower() == "true")
