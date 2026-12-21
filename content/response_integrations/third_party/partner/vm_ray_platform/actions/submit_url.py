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

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED, EXECUTION_STATE_INPROGRESS

# Import Siemplify libraries
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import InsightType
from soar_sdk.SiemplifyUtils import construct_csv, output_handler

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
from ..core.utils_manager import csv_to_list, get_url_entities, validate_integer_param
from ..core.vmray_api_manager import VMRay
from ..core.vmray_exceptions import InvalidAnalyzerModeException, InvalidIntegerException, NoEntitiesException

SUPPORTED_ANALYZER_MODES = (
    ANALYZER_MODE.REPUTATION,
    ANALYZER_MODE.REPUTATION_STATIC,
    ANALYZER_MODE.REPUTATION_STATIC_DYNAMIC,
    ANALYZER_MODE.STATIC_DYNAMIC,
    ANALYZER_MODE.STATIC,
)

# Extra buffer (seconds) added on top of the VMRay analysis timeout before this
# action gives up polling an individual submission and reports it as timed out.
POLL_TIMEOUT_BUFFER_SECONDS = 60


def get_original_identifier(entity):
    """
    Return the entity identifier in its original casing. Some SOAR entity
    types normalize URLs to uppercase on ingestion; if that happened, the
    original value is preserved under the 'OriginalIdentifier' additional
    property.
    :param entity: SOAR entity object
    :return: original-case identifier string
    """
    if entity.additional_properties and entity.additional_properties.get("OriginalIdentifier"):
        return entity.additional_properties.get("OriginalIdentifier")
    return entity.identifier


def build_url_targets(siemplify, url_param):
    """
    Build the ordered, de-duplicated list of URLs to process along with a
    mapping back to their SOAR entity (when applicable).
    :return: (ordered list of url strings, dict url -> entity or None)
    """
    entity_map = {}
    ordered_urls = []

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


def build_table_rows(url_states):
    rows = []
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


def start_submissions(siemplify, vmray, ordered_urls):
    """
    Submit every URL to VMRay (first run only).
    :return: dict url -> state dict
    """
    url_states = {}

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
                siemplify.LOGGER.info(
                    "URL %s submitted to VMRay (submission_id=%s)." % (url, submission["submission_id"])
                )
            else:
                url_states[url] = {
                    "finished": True,
                    "failed": True,
                    "status": "failed",
                    "reason": "submission failed",
                }
                siemplify.LOGGER.error("Submission failed for URL %s." % url)
        except Exception as err:
            url_states[url] = {
                "finished": True,
                "failed": True,
                "status": "failed",
                "reason": "submission failed",
            }
            siemplify.LOGGER.error("Submission failed for URL %s. Error: %s" % (url, err))

    return url_states


def poll_submissions(siemplify, vmray, url_states, started_at, analysis_timeout):
    """
    Poll every pending submission once. Updates url_states in place.
    :return: bool - True if all submissions have reached a terminal state
    """
    all_done = True
    poll_deadline = started_at + analysis_timeout + POLL_TIMEOUT_BUFFER_SECONDS

    for url, state in url_states.items():
        if state.get("finished"):
            continue

        submission_id = state["submission_id"]

        # is_submission_finished() already swallows and logs its own
        # exceptions, returning (None, None) when the check itself fails
        # (treated the same as "still running" until the poll deadline).
        finished, result = vmray.is_submission_finished(submission_id)

        if finished:
            state["finished"] = True
            state["failed"] = False
            state["status"] = result.get("submission_status", "success")
            state["verdict"] = result.get("submission_verdict")
            state["severity"] = result.get("submission_severity")
            state["score"] = result.get("submission_score")
            state["webif_url"] = result.get("submission_webif_url")
            siemplify.LOGGER.info("Submission %s (URL %s) finished." % (submission_id, url))
        elif time.time() > poll_deadline:
            state["finished"] = True
            state["failed"] = True
            state["status"] = "timed out"
            state["reason"] = "timed out"
            siemplify.LOGGER.error("Submission %s (URL %s) timed out." % (submission_id, url))
        else:
            all_done = False
            siemplify.LOGGER.info("Submission %s (URL %s) is still running." % (submission_id, url))

    return all_done


def prepare_url_insight(url, state, sample=None, analyses=None):
    """
    Build the Case Wall insight for one submitted URL: verdict and score, the
    sample's type / created time / hashes, detections, the analyses that ran and a
    link to VMRay. A failed or timed-out submission gets an alert block with the
    real reason instead of a verdict.

    :param url: the submitted URL
    :param state: per-URL state dict built by start_submissions()/poll_submissions()
    :param sample: optional dict from insight.sample_facts(); empty when the lookup failed
    :param analyses: optional raw analysis list from VMRay.get_submission_analyses()
    :return: str HTML content
    """
    sample = sample or {}
    ids = [("Submission ID", state.get("submission_id")), ("Sample ID", state.get("sample_id"))]

    if state.get("failed"):
        outcome = "timed_out" if state.get("status") == "timed out" else "failed"
        return insight.card(
            insight.title("VMRay URL Submission", url),
            insight.hero(outcome, verdict_label="Submission Status"),
            insight.error_banner("VMRay could not analyse this URL", state.get("reason") or "submission failed"),
            insight.tiles(ids),
            insight.more_info(state.get("webif_url"), "View in VMRay"),
        )

    verdict = str(state.get("verdict") or "unknown").lower()
    severity = state.get("severity")
    parts = [
        insight.title("VMRay URL Submission", url),
        insight.hero(
            verdict,
            state.get("score"),
            "Score",
            badges=[("Severity: %s" % severity, insight.verdict_color(severity))] if severity else None,
        ),
        insight.tiles(
            [("Type", sample.get("type")), ("Created", sample.get("created")), ("Status", state.get("status"))] + ids
        ),
    ]
    if sample:
        parts.append(insight.chips("Threat Names", sample.get("threat_names"), "danger"))
        parts.append(insight.chips("Classifications", sample.get("classifications"), "neutral"))
        parts.append(
            insight.hash_block([
                ("MD5", sample.get("md5")),
                ("SHA1", sample.get("sha1")),
                ("SHA256", sample.get("sha256")),
            ])
        )

    analysis_list = analyses.get("data") if isinstance(analyses, dict) else analyses
    if analysis_list:
        parts.append(insight.section_title("Analyses (%d)" % len(analysis_list)))
        parts.append(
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
            )
        )

    parts.append(insight.more_info(state.get("webif_url"), "View in VMRay"))
    return insight.card(*parts)


def finalize(siemplify, vmray, ordered_urls, entity_map, url_states, create_insight=True):
    """Enrich entities, build JSON/table output and the Case Wall message."""
    json_results = []
    finished_urls = []
    not_processed_urls = []
    enriched_entities = []
    insight_failed = []

    for url in ordered_urls:
        state = url_states[url]
        json_results.append({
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
        })

        entity = entity_map.get(url)

        if create_insight:
            # One insight per URL (success or failure), so a failure reason is visible on the Case Wall.
            sample, analyses = {}, None
            if not state.get("failed"):
                # One sample lookup + one analyses lookup for the extra fields; the insight
                # is still created with what we have if either lookup fails.
                try:
                    sample = insight.sample_facts(vmray.get_sample(state["sample_id"], sample_id=True))
                    analyses = vmray.get_submission_analyses(state["submission_id"])
                except Exception as err:
                    siemplify.LOGGER.error("Extra lookups for %s failed: %s" % (url, err))
            try:
                siemplify.create_case_insight(
                    triggered_by=INTEGRATION_NAME,
                    title="VMRay URL Submission - %s" % url,
                    content=prepare_url_insight(url, state, sample, analyses),
                    entity_identifier=entity.identifier if entity is not None else "",
                    severity=insight.insight_severity("failed" if state.get("failed") else state.get("verdict")),
                    insight_type=InsightType.General,
                )
            except Exception as err:
                insight_failed.append("%s (error: %s)" % (url, err))
                siemplify.LOGGER.error("Failed to create insight for %s: %s" % (url, err))

        if state.get("failed"):
            reason = state.get("reason") or "submission failed"
            not_processed_urls.append("%s (%s)" % (url, reason))
            continue

        finished_urls.append(url)

        if entity is not None:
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
            enriched_entities.append(entity)

        if state.get("webif_url"):
            siemplify.result.add_link("VMRay Sample - %s" % url, state["webif_url"])

    if enriched_entities:
        siemplify.update_entities(enriched_entities)

    table_rows = build_table_rows(url_states)
    if table_rows:
        siemplify.result.add_data_table("Submission Results", construct_csv(table_rows))

    siemplify.result.add_result_json(json.dumps(json_results))

    output_lines = []
    if finished_urls:
        output_lines.append(
            "Successfully retrieved VMRay submission results for the following URLs: %s" % ", ".join(finished_urls)
        )
    if not_processed_urls:
        output_lines.append(
            "Could not retrieve VMRay submission results for the following URLs: %s" % ", ".join(not_processed_urls)
        )

    if insight_failed:
        output_lines.append("WARNING: Failed to create the case insight for: %s" % ", ".join(insight_failed))

    output_message = "\n".join(output_lines)
    result_value = bool(finished_urls)

    return output_message, result_value


@output_handler
def main(is_first_run):
    siemplify = SiemplifyAction()
    siemplify.script_name = SUBMIT_URL_SCRIPT_NAME

    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # Initializing integration parameters
    api_key = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
    )
    url_conf = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
    )
    ssl_verify = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Verify SSL", input_type=bool, is_mandatory=True, print_value=True
    )

    # Action specific parameters
    url_param = siemplify.extract_action_param(param_name="URL", input_type=str, is_mandatory=False, print_value=True)
    submission_comment = siemplify.extract_action_param(
        param_name="Submission Comment", input_type=str, is_mandatory=False, print_value=True
    )
    tags_param = siemplify.extract_action_param(param_name="Tags", input_type=str, is_mandatory=False, print_value=True)
    analysis_timeout_param = siemplify.extract_action_param(
        param_name="Analysis Timeout", input_type=str, is_mandatory=False, print_value=True
    )
    analyzer_mode_param = siemplify.extract_action_param(
        param_name="Analyzer Mode", input_type=str, is_mandatory=False, print_value=True
    )

    create_insight = siemplify.extract_action_param(
        param_name="Create Insight", input_type=bool, default_value=True, is_mandatory=False, print_value=True
    )

    VMRayConfig.API_KEY = api_key
    VMRayConfig.URL = url_conf
    VMRayConfig.SSL_VERIFY = ssl_verify

    status = EXECUTION_STATE_INPROGRESS
    result_value = False
    output_message = ""

    try:
        if submission_comment and submission_comment.strip():
            VMRayConfig.SUBMISSION_COMMENT = submission_comment.strip()

        tags = csv_to_list(tags_param)
        if tags:
            VMRayConfig.SUBMISSION_TAGS = tags

        analysis_timeout = validate_integer_param(
            analysis_timeout_param, "Analysis Timeout", allow_none=True, min_value=1
        )
        if analysis_timeout is None:
            analysis_timeout = VMRayConfig.ANALYSIS_TIMEOUT
        else:
            VMRayConfig.ANALYSIS_TIMEOUT = analysis_timeout

        if analyzer_mode_param and analyzer_mode_param.strip():
            analyzer_mode = analyzer_mode_param.strip()
            if analyzer_mode not in SUPPORTED_ANALYZER_MODES:
                raise InvalidAnalyzerModeException(
                    "Invalid value for 'Analyzer Mode'. Supported values are: %s" % ", ".join(SUPPORTED_ANALYZER_MODES)
                )
            VMRayConfig.ANALYZER_MODE = analyzer_mode

        siemplify.LOGGER.info("----------------- Main - Started -----------------")

        vmray = VMRay(siemplify.LOGGER, VMRayConfig)
        vmray.authenticate()
        vmray.healthcheck()

        if is_first_run:
            ordered_urls, entity_map = build_url_targets(siemplify, url_param)

            if not ordered_urls:
                raise NoEntitiesException(
                    "No URL entities found in scope. Please run the action on URL entities or provide a value in 'URL'."
                )

            url_states = start_submissions(siemplify, vmray, ordered_urls)

            state_blob = {
                "ordered_urls": ordered_urls,
                "entity_identifiers": {
                    url: (entity.identifier if entity else None) for url, entity in entity_map.items()
                },
                "url_states": url_states,
                "started_at": time.time(),
                "analysis_timeout": analysis_timeout,
            }
        else:
            additional_data = siemplify.extract_action_param(param_name="additional_data", default_value="{}")
            state_blob = json.loads(additional_data)
            ordered_urls = state_blob["ordered_urls"]
            url_states = state_blob["url_states"]

            # Re-resolve entity objects for this run (entity refs aren't preserved across runs)
            current_entities = {get_original_identifier(e).strip(): e for e in get_url_entities(siemplify)}
            entity_map = {url: current_entities.get(url) for url in ordered_urls}

            poll_submissions(siemplify, vmray, url_states, state_blob["started_at"], state_blob["analysis_timeout"])

        all_done = all(state.get("finished") for state in url_states.values())

        if all_done:
            output_message, result_value = finalize(
                siemplify, vmray, ordered_urls, entity_map, url_states, create_insight
            )
            status = EXECUTION_STATE_COMPLETED
        else:
            pending = [u for u, s in url_states.items() if not s.get("finished")]
            output_message = "Waiting for VMRay analysis to finish for the following URLs: %s" % ", ".join(pending)
            result_value = json.dumps(state_blob)
            status = EXECUTION_STATE_INPROGRESS

    except (InvalidIntegerException, InvalidAnalyzerModeException) as err:
        status = EXECUTION_STATE_FAILED
        result_value = False
        output_message = str(err)
        siemplify.LOGGER.error("%s action failed. Reason: %s" % (SUBMIT_URL_SCRIPT_NAME, err))

    except NoEntitiesException as err:
        status = EXECUTION_STATE_COMPLETED
        result_value = False
        output_message = str(err)
        siemplify.result.add_result_json(json.dumps([]))
        siemplify.LOGGER.info("%s: %s" % (SUBMIT_URL_SCRIPT_NAME, err))

    except Exception as err:
        status = EXECUTION_STATE_FAILED
        result_value = False
        output_message = COMMON_ACTION_ERROR_MESSAGE % (SUBMIT_URL_SCRIPT_NAME, err)
        siemplify.LOGGER.exception(err)

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.LOGGER.info(
        "\n  status: %s\n  result_value: %s\n  output_message: %s" % (status, result_value, output_message)
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    is_first_run = len(sys.argv) < 3 or sys.argv[2].lower() == "true"
    main(is_first_run)
