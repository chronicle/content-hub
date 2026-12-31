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
from __future__ import annotations

import json
from typing import TYPE_CHECKING

from soar_sdk.SiemplifyDataModel import InsightType
from TIPCommon.base.action import Action, ExecutionState

from ..core import insight_utils as insight
from ..core.conf import GET_CHILD_SAMPLES_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import validate_integer_param
from ..core.vmray_api_manager import VMRay

if TYPE_CHECKING:
    from TIPCommon.types import Entity, SingleJson

VERDICT_ORDER: list[str] = ["malicious", "suspicious", "unknown", "clean"]
MAX_INSIGHT_ROWS: int = 50


def _verdict_rank(verdict: str) -> int:
    """Return the sort rank of a verdict, worst first; unrecognised verdicts rank last."""
    try:
        return VERDICT_ORDER.index(verdict)
    except ValueError:
        return len(VERDICT_ORDER)


def _verdict_of(child: SingleJson) -> str:
    """Return the normalised verdict of a child sample."""
    return str(child.get("verdict") or "unknown").lower()


def _sort_children(child_samples: list[SingleJson]) -> list[SingleJson]:
    """Order the children worst verdict first, keeping the original order within a verdict."""
    items = sorted(
        enumerate(child_samples),
        key=lambda pair: (_verdict_rank(_verdict_of(pair[1])), pair[0]),
    )
    return [child for _, child in items]


def _count_verdicts(children: list[SingleJson]) -> dict[str, int]:
    """Count the children per verdict."""
    counts: dict[str, int] = {}
    for child in children:
        verdict = _verdict_of(child)
        counts[verdict] = counts.get(verdict, 0) + 1
    return counts


def _is_nested(children: list[SingleJson]) -> bool:
    """Return True when any child sits deeper than the first level."""
    return any(depth > 1 for depth in (child.get("depth") for child in children) if depth is not None)


def _build_subtitle(children: list[SingleJson], nested: bool) -> str:
    """Build the insight subtitle with the child count and, when known, the direct/nested split."""
    depths = [child.get("depth") for child in children if child.get("depth") is not None]
    direct = sum(1 for depth in depths if depth == 1)
    subtitle = "%d child sample%s found" % (len(children), "" if len(children) == 1 else "s")
    if depths:
        subtitle += " (%d direct, %d nested)" % (direct, len(children) - direct) if nested else " (all direct children)"
    return subtitle


def _build_row(child: SingleJson, nested: bool) -> list[str]:
    """Build one table row for a child sample."""
    extra = [("SHA256", child.get("sha256"))]
    if nested and child.get("parent_sample_id") is not None:
        extra.append(("Parent", child.get("parent_sample_id")))
    return (
        [
            "<strong>%s</strong>%s" % (insight.esc(child.get("filename") or "-"), insight.sub_lines(extra)),
            insight.esc(child.get("type") or "-"),
            insight.link(child.get("web_url"), child.get("sample_id")),
            insight.esc(child.get("relation_type") or "-"),
        ]
        + ([insight.esc(child.get("depth") if child.get("depth") is not None else "-")] if nested else [])
        + [insight.verdict_text(child.get("verdict"))]
    )


def prepare_child_samples_insight(child_samples: list[SingleJson], _parent_sample_id: str) -> str:
    """Build the Case Wall insight for the files found inside a sample.

    Shows verdict counts and a table (file name with its SHA256, type, sample link,
    relation, verdict), worst verdict first. A Depth column and the parent sample are
    added only when nested children were returned.

    Args:
        child_samples: The list returned by VMRay.get_child_samples().
        _parent_sample_id: The id of the sample the children belong to.

    Returns:
        The HTML content of the insight.
    """
    children = _sort_children(child_samples)
    nested = _is_nested(children)
    headers = ["File name", "Type", "Sample", "Relation"] + (["Depth"] if nested else []) + ["Verdict"]
    rows = [_build_row(child, nested) for child in children[:MAX_INSIGHT_ROWS]]
    counts = _count_verdicts(children)

    parts = [
        insight.title("VMRay Child Samples", _build_subtitle(children, nested)),
        insight.tiles(
            [
                (verdict.capitalize(), count)
                for verdict, count in sorted(counts.items(), key=lambda kv: _verdict_rank(kv[0]))
            ],
            min_width=110,
        ),
        insight.data_table(headers, rows, nowrap_cols=(2, 3, len(headers) - 1)),
    ]
    if len(children) > MAX_INSIGHT_ROWS:
        parts.append(insight.note("+%d more child sample(s) in VMRay" % (len(children) - MAX_INSIGHT_ROWS)))
    return insight.card(*parts)


def worst_verdict(child_samples: list[SingleJson]) -> str:
    """Return the most severe verdict among the children (drives the insight severity)."""
    verdicts = [_verdict_of(child) for child in child_samples]
    return min(verdicts, key=_verdict_rank) if verdicts else "unknown"


class GetChildSamples(Action):
    """Retrieve the child samples (files found inside a sample) from VMRay."""

    def __init__(self) -> None:
        super().__init__(GET_CHILD_SAMPLES_SCRIPT_NAME)
        self.sample_id: str = ""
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
        self.sample_id = soar.extract_action_param(
            param_name="Sample ID", input_type=str, is_mandatory=True, print_value=True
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

    def _fail(self, message: str) -> None:
        """Mark the action as failed with the given message."""
        self.output_message = message
        self.result_value = False
        self.execution_state = ExecutionState.FAILED

    def _create_insight(self, child_samples: list[SingleJson]) -> None:
        """Create the case insight, appending a warning to the output message if that fails."""
        try:
            self.soar_action.create_case_insight(
                triggered_by=INTEGRATION_NAME,
                title="VMRay Child Samples for Sample %s" % self.sample_id,
                content=prepare_child_samples_insight(child_samples, self.sample_id),
                entity_identifier="",
                severity=insight.insight_severity(worst_verdict(child_samples)),
                insight_type=InsightType.General,
            )
        except Exception as err:
            message = "Child samples insight creation failed. Error: %s" % err
            self.logger.error(message)
            self.output_message += " WARNING: %s" % message

    @staticmethod
    def _result_payload(child_samples: list[SingleJson]) -> SingleJson:
        """Build the JSON result: the children plus the ``child_count`` / ``child_samples_json`` fields the
        enrichment playbooks read.

        The playbook placeholder engine substitutes an empty list as nothing, which leaves the template's JSON
        object invalid, so with no children ``child_samples_json`` is an empty object (the templates read it as
        ``children or []``).
        """
        return {
            "child_samples": child_samples,
            "child_samples_json": child_samples or {},
            "child_count": len(child_samples),
        }

    def _report_children(self, child_samples: list[SingleJson]) -> None:
        """Report the retrieved children as the action result."""
        self.execution_state = ExecutionState.COMPLETED
        self.output_message = "Child samples retrieved successfully for %s" % self.sample_id
        self.result_value = True
        self.soar_action.result.add_result_json(json.dumps(self._result_payload(child_samples)))
        if self.create_insight:
            self._create_insight(child_samples)
        self.logger.info("%s action finished successfully." % GET_CHILD_SAMPLES_SCRIPT_NAME)

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Retrieve the child samples of the sample and report them."""
        try:
            self.sample_id = str(validate_integer_param(self.sample_id, "Sample ID"))
            self.api_client.authenticate()
            self.api_client.healthcheck()
            child_samples = self.api_client.get_child_samples(self.sample_id)

            if child_samples is None:
                # the lookup itself failed (parent sample not found / API error), which is not the
                # same thing as a sample that simply has no children
                self._fail("Failed to retrieve child samples for %s from VMRay." % self.sample_id)
                self.logger.info("%s action failed." % GET_CHILD_SAMPLES_SCRIPT_NAME)
            elif child_samples:
                self._report_children(child_samples)
            else:
                # still publish the (empty) fields so the playbook templates that read them can render
                self.soar_action.result.add_result_json(json.dumps(self._result_payload([])))
                self._fail("No child sample for %s was found in VMRay database." % self.sample_id)
                self.logger.info("%s action failed." % GET_CHILD_SAMPLES_SCRIPT_NAME)
        except Exception as err:
            self._fail("Error occurred when retrieving child samples for %s. Error: %s" % (self.sample_id, err))
            self.logger.exception(err)


def main() -> None:
    """Run the Get Child Samples action."""
    GetChildSamples().run()


if __name__ == "__main__":
    main()
