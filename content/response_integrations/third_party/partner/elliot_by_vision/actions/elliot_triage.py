"""Elliot Triage: asks Elliot for a verdict on the case and writes the Vision assessment.

The action re-triages a case only on a material change (a new rule, a new public IP or domain, or a higher
severity) so the verdict does not flip on every alert that joins the case. It never closes a case, and it changes
the case priority only when Change Priority is enabled.
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Callable
from typing import TypeVar

import requests
from TIPCommon.base.action import CaseInsight, InsightSeverity, InsightType
from TIPCommon.extraction import extract_action_param
from TIPCommon.rest.soar_api import remove_case_tag
from TIPCommon.types import SingleJson

from ..core.assessment import (
    Assessment,
    Coverage,
    TriageResult,
    assess,
    comment_text,
    elliot_link,
    insight_html,
    is_verdict_tag,
    parse_triage_response,
)
from ..core.base_action import BaseVisionAction
from ..core.case_reader import read_case
from ..core.constants import (
    CONTEXT_KEY_FINGERPRINT,
    CONTEXT_KEY_HISTORY,
    CONTEXT_KEY_TAGS,
    ELLIOT_TRIAGE_SCRIPT_NAME,
    INTEGRATION_DISPLAY_NAME,
    INTEGRATION_IDENTIFIER,
    MAX_HISTORY,
)
from ..core.exceptions import VisionApiError, VisionAuthError, VisionNotFoundError
from ..core.intel import (
    DomainFacts,
    IpFacts,
    domain_profile_matches,
    read_domain_profile,
    read_ip_profile,
)
from ..core.snapshot import (
    CaseView,
    build_snapshot,
    detection_id,
    fingerprint,
    infrastructure,
    material_change,
)

HIGH_PRIORITY = 80
RESULT_NO_CHANGE = "No Material Change"
RESULT_UNAVAILABLE = "Unavailable"

_T = TypeVar("_T")


class ElliotTriage(BaseVisionAction):
    def _extract_action_parameters(self) -> None:
        soar = self.soar_action
        self.params.max_entities = extract_action_param(
            soar, param_name="Max Entities", default_value="10", input_type=str
        )
        self.params.elliot_triage = extract_action_param(
            soar, param_name="Elliot Triage", default_value=True, input_type=bool
        )
        self.params.add_tags = extract_action_param(soar, param_name="Add Tags", default_value=True, input_type=bool)
        self.params.change_priority = extract_action_param(
            soar, param_name="Change Priority", default_value=False, input_type=bool
        )
        self.params.force = extract_action_param(
            soar, param_name="Force Re-assessment", default_value=False, input_type=bool
        )

    def _validate_params(self) -> None:
        try:
            self.params.max_entities = int(str(self.params.max_entities).strip())
        except ValueError as error:
            raise ValueError("Max Entities must be a whole number between 1 and 50") from error
        if not 1 <= self.params.max_entities <= 50:
            raise ValueError("Max Entities must be between 1 and 50")

    # ------------------------------------------------------------------ main

    def _perform_action(self, _: object = None) -> None:
        case = read_case(self.soar_action)
        current = fingerprint(case)
        previous = _json_property(self.soar_action.get_case_context_property(CONTEXT_KEY_FINGERPRINT), {})
        reasons = material_change(previous, current)
        if not reasons and not self.params.force:
            self._set_verdict_result(RESULT_NO_CHANGE)
            self.json_results = {"status": "no_material_change", "fingerprint": current}
            self.output_message = (
                f"No material change since the last {INTEGRATION_DISPLAY_NAME} assessment (no new rule, public IP "
                "or domain, and no higher severity); the case was not re-triaged."
            )
            return

        history: list[SingleJson] = _json_property(self.soar_action.get_case_context_property(CONTEXT_KEY_HISTORY), [])
        previous_tags: list[str] = _json_property(self.soar_action.get_case_context_property(CONTEXT_KEY_TAGS), [])
        ips, domain_facts, coverage = self._lookups(case)

        triage, omitted_sentence = self._triage(case, history)
        previous_verdict = next((t for t in previous_tags if is_verdict_tag(t)), "")
        assessment = assess(triage, ips, domain_facts, coverage, previous_verdict_tag=previous_verdict)
        assessment.omitted_sentence = omitted_sentence

        applied_tags, priority_changed = self._record_assessment(case, assessment, current, history, previous_tags)
        detection = detection_id(case.case_id)
        self.json_results = _result(assessment, detection, reasons, applied_tags, priority_changed)
        self._set_verdict_result(triage.verdict if triage.ok else RESULT_UNAVAILABLE)
        self.output_message = _message(assessment, reasons)

    def _set_verdict_result(self, value: str) -> None:
        # The script result is the verdict text, for playbook branching. TIPCommon's result_value setter
        # accepts booleans only, so the value is written to the underlying field.
        self._result_value = value

    # ---------------------------------------------------------------- steps

    def _lookups(self, case: CaseView) -> tuple[list[IpFacts], list[DomainFacts], Coverage]:
        cap = self.params.max_entities
        ip_values, domain_values = infrastructure(case)
        coverage = Coverage(omitted_by_cap=max(0, len(ip_values) - cap) + max(0, len(domain_values) - cap))
        ips: list[IpFacts] = []
        domain_facts: list[DomainFacts] = []
        for value in ip_values[:cap]:
            coverage.attempted += 1
            profile = self._lookup(self.api_client.get_ip_profile, value, coverage)
            if profile is not None:
                ips.append(read_ip_profile(value, profile))
        for value in domain_values[:cap]:
            coverage.attempted += 1
            profile = self._lookup(self.api_client.get_domain_profile, value, coverage)
            if profile is not None:
                if not profile or domain_profile_matches(value, profile):
                    domain_facts.append(read_domain_profile(value, profile))
                else:
                    coverage.succeeded -= 1
                    coverage.failed += 1
                    coverage.errors.append(f"{value}: unexpected profile")
        return ips, domain_facts, coverage

    def _lookup(self, fetch: Callable[[str], SingleJson], value: str, coverage: Coverage) -> SingleJson | None:
        try:
            profile = fetch(value)
        except VisionAuthError:
            raise
        except VisionNotFoundError:
            coverage.succeeded += 1
            return {}
        except VisionApiError as e:
            coverage.failed += 1
            coverage.errors.append(f"{value}: {e.status_code or 'no response'}")
            return None
        coverage.succeeded += 1
        return profile

    def _triage(self, case: CaseView, history: list[SingleJson]) -> tuple[TriageResult, str]:
        if not self.params.elliot_triage:
            return TriageResult(ok=False, note="Elliot Triage is turned off for this action"), ""
        payload, omitted = build_snapshot(case, history)
        try:
            body = self.api_client.triage(payload)
        except VisionAuthError:
            raise
        except VisionApiError as e:
            label = f"HTTP {e.status_code}" if e.status_code else "no response (timeout or connection failure)"
            return TriageResult(ok=False, note=label), omitted.sentence()
        return parse_triage_response(body), omitted.sentence()

    def _record_assessment(
        self,
        case: CaseView,
        assessment: Assessment,
        current: SingleJson,
        history: list[SingleJson],
        previous_tags: list[str],
    ) -> tuple[list[str], bool]:
        """Write the comment, insight, tags and priority, and store the fingerprint and history on the case."""
        triage = assessment.triage
        assessed_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M")
        number = len(history) + 1
        detection = detection_id(case.case_id)
        self.soar_action.add_comment(comment_text(assessment, detection, assessed_at, number))
        self.case_insights.append(
            CaseInsight(
                triggered_by=INTEGRATION_IDENTIFIER,
                title=f"{INTEGRATION_DISPLAY_NAME}: {_title(assessment)}",
                content=insight_html(assessment, detection, assessed_at, number),
                severity=InsightSeverity.WARN
                if assessment.verdict in ("High risk", "Suspicious")
                else InsightSeverity.INFO,
                insight_type=InsightType.General,
            )
        )
        applied_tags = self._apply_tags(assessment, previous_tags) if self.params.add_tags else []
        priority_changed = self._maybe_raise_priority(case, assessment)

        history.append({
            "assessed_at": assessed_at,
            "verdict": triage.verdict or RESULT_UNAVAILABLE,
            "confidence": triage.confidence,
            "infrastructure": assessment.verdict,
            "explanation": triage.explanation[:500],
        })
        self.soar_action.set_case_context_property(CONTEXT_KEY_FINGERPRINT, json.dumps(current))
        self.soar_action.set_case_context_property(CONTEXT_KEY_HISTORY, json.dumps(history[-MAX_HISTORY:]))
        if self.params.add_tags:
            self.soar_action.set_case_context_property(CONTEXT_KEY_TAGS, json.dumps(applied_tags))
        return applied_tags, priority_changed

    def _apply_tags(self, assessment: Assessment, previous_tags: list[str]) -> list[str]:
        for tag in previous_tags:
            if tag not in assessment.tags:
                try:
                    remove_case_tag(self.soar_action, int(self.soar_action.case_id), tag)
                except requests.RequestException as e:
                    self.logger.warn(f"Could not remove the earlier tag {tag!r}: {e}")
        for tag in assessment.tags:
            if tag not in previous_tags:
                self.soar_action.add_tag(tag)
        return assessment.tags

    def _maybe_raise_priority(self, case: CaseView, assessment: Assessment) -> bool:
        if not self.params.change_priority:
            return False
        triage = assessment.triage
        raise_it = (assessment.verdict == "High risk" and assessment.state != "skipped") or (
            triage.ok and triage.verdict == "True Positive" and triage.confidence == "high"
        )
        try:
            current = int(case.priority or 0)
        except (TypeError, ValueError):
            current = 0
        if raise_it and current < HIGH_PRIORITY:
            self.soar_action.change_case_priority(HIGH_PRIORITY)
            return True
        return False


# ---------------------------------------------------------------------- helpers


def _json_property(value: object, default: _T) -> _T:
    if not value:
        return default
    if isinstance(value, (list, dict)):
        return value
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return default
    return parsed if isinstance(parsed, type(default)) else default


def _title(assessment: Assessment) -> str:
    triage = assessment.triage
    if triage.ok:
        return f"{triage.verdict} ({triage.confidence}) · {assessment.verdict}"
    return assessment.verdict


def _result(
    assessment: Assessment, detection: str, reasons: list[str], tags: list[str], priority_changed: bool
) -> SingleJson:
    triage = assessment.triage
    return {
        "status": "assessed",
        "verdict": triage.verdict if triage.ok else RESULT_UNAVAILABLE,
        "confidence": triage.confidence,
        "explanation": triage.explanation,
        "triage_note": triage.note,
        "infrastructure_verdict": assessment.verdict,
        "coverage": assessment.state,
        "conflict": assessment.conflict,
        "disposition": assessment.disposition,
        "next_step": assessment.next_step,
        "tags": tags,
        "priority_raised": priority_changed,
        "material_change": reasons,
        "omitted": assessment.omitted_sentence,
        "entities": [
            {
                "entity": ip.value,
                "type": "ip",
                "risk": ip.risk,
                "class": [t for _, t in ip.class_tags],
                "owner": ip.owner,
            }
            for ip in assessment.ips
        ]
        + [
            {"entity": d.value, "type": "domain", "risk": d.risk, "class": [t for _, t in d.class_tags], "owner": ""}
            for d in assessment.domains
        ],
        "elliot_link": elliot_link(detection),
    }


def _message(assessment: Assessment, reasons: list[str]) -> str:
    triage = assessment.triage
    if triage.ok:
        head = (
            f"Successfully triaged the case using {INTEGRATION_DISPLAY_NAME}: {triage.verdict} ({triage.confidence})."
        )
    else:
        head = (
            f"{INTEGRATION_DISPLAY_NAME} wrote the infrastructure assessment; "
            f"Elliot verdict unavailable ({triage.note})."
        )
    return f"{head} Infrastructure: {assessment.verdict}. Trigger: {', '.join(reasons)}."


def main() -> None:
    ElliotTriage(ELLIOT_TRIAGE_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
