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
from ..core.conf import GET_SAMPLE_VTI_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig

# Import conntector related libraries
from ..core.utils_manager import validate_integer_param
from ..core.vmray_api_manager import VMRay

if TYPE_CHECKING:
    from TIPCommon.types import Entity, SingleJson


def prepare_vtis_for_insight(
    response_dict: SingleJson | None, sample_id: str, sample_webif_url: str | None = None
) -> str:
    """Build the Case Wall insight for the sample's VMRay Threat Identifiers.

    The insight is a table sorted by score descending with score, category,
    operation and classification.

    Args:
        response_dict: Dict as returned by VMRay.parse_sample_vtis() ({category: [vti, ...]}).
        sample_id: Id value of the sample.
        sample_webif_url: Optional direct link to the sample in VMRay.

    Returns:
        HTML content of the insight.
    """
    rows = _flatten_vtis(response_dict)
    if not rows:
        return insight.card(insight.empty_state("No VMRay threat identifiers available."))

    rows.sort(key=lambda row: (-row["score"], row["_i"]))
    return insight.card(
        insight.title(
            "VMRay Threat Identifiers", "%d %s" % (len(rows), "indicator" if len(rows) == 1 else "indicators")
        ),
        insight.data_table(
            ["Score", "Category", "Operation", "Classification"], _vti_table_rows(rows), nowrap_cols=(0, 1)
        ),
        insight.more_info(sample_webif_url, f"View Sample {sample_id} in VMRay"),
    )


def _flatten_vtis(response_dict: SingleJson | None) -> list[SingleJson]:
    """Flatten {category: [vti, ...]} into one row per VTI, remembering the original order in `_i`."""
    rows: list[SingleJson] = []
    for category, vtis in (response_dict or {}).items():
        for vti in vtis or []:
            rows.append({
                "category": category,
                "operation": vti.get("operation", ""),
                "score": vti.get("score", 0) or 0,
                "classifications": vti.get("classifications") or [],
                "_i": len(rows),
            })
    return rows


def _vti_table_rows(rows: list[SingleJson]) -> list[list[str]]:
    """Render the HTML cells of each VTI row; scores are clamped to 0-5."""
    table_rows: list[list[str]] = []
    for row in rows:
        try:
            score = max(0, min(5, int(row["score"])))
        except (TypeError, ValueError):
            score = 0
        table_rows.append([
            insight.badge(f"{score}/5", insight.score_color(score, 5), min_width=38),
            f"<strong>{insight.esc(row['category'])}</strong>",
            insight.esc(row["operation"]),
            insight.inline_chips(row["classifications"]),
        ])
    return table_rows


class GetSampleVtis(Action):
    """Retrieve the VMRay Threat Identifiers of a sample."""

    def __init__(self) -> None:
        super().__init__(GET_SAMPLE_VTI_SCRIPT_NAME)
        self.sample_id: str = ""
        self.create_insight: bool | None = None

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
        min_vti_score = soar.extract_action_param(
            param_name="Min VTI Score", input_type=str, is_mandatory=False, print_value=True
        )
        self.create_insight = soar.extract_action_param(
            param_name="Create Insight", input_type=bool, is_mandatory=False, print_value=True
        )
        VMRayConfig.API_KEY = api_key
        VMRayConfig.URL = url
        VMRayConfig.SSL_VERIFY = ssl_verify

        # check and initialize given parameters to config
        if min_vti_score is not None and min_vti_score.isnumeric():
            VMRayConfig.MIN_VTI_SCORE = int(min_vti_score)

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Retrieve the sample VTIs, reporting the outcome as the action result."""
        try:
            self.sample_id = str(validate_integer_param(self.sample_id, "Sample ID"))
            self.api_client.authenticate()
            self.api_client.healthcheck()
            sample_vtis = self.api_client.get_sample_vtis(self.sample_id)
            if sample_vtis is None:
                self.output_message = f"No VTIs were found for sample {self.sample_id}."
                self.result_value = False
                self.execution_state = ExecutionState.COMPLETED
                self.logger.info(f"{GET_SAMPLE_VTI_SCRIPT_NAME} found no data.")
                return
            self._publish_vtis(sample_vtis)
        except Exception as err:
            self.output_message = f"Failed to retrieve the VTIs of sample {self.sample_id}. Error: {err}"
            self.result_value = False
            self.execution_state = ExecutionState.FAILED
            self.logger.exception(err)

    def _publish_vtis(self, sample_vtis: SingleJson) -> None:
        """Parse the VTIs, add them to the result JSON and optionally create an insight."""
        parsed_vtis = self.api_client.parse_sample_vtis(sample_vtis)
        self.execution_state = ExecutionState.COMPLETED
        self.output_message = f"Sample VTIs retrieved successfully for {self.sample_id}"
        self.result_value = True

        # Adding sample metadata to result json
        self.soar_action.result.add_result_json(json.dumps({"sample_vtis": parsed_vtis}))

        if self.create_insight:
            self._create_vti_insight(parsed_vtis)

        self.logger.info(f"{GET_SAMPLE_VTI_SCRIPT_NAME} action finished successfully.")

    def _create_vti_insight(self, parsed_vtis: SingleJson) -> None:
        """Create the VTI case insight; a failure is appended to the output message as a warning."""
        self.logger.info("Creating case insight for found VTI's.")
        sample_webif_url = self._fetch_webif_url()
        try:
            message = prepare_vtis_for_insight(parsed_vtis, self.sample_id, sample_webif_url)
            self.soar_action.create_case_insight(
                triggered_by=INTEGRATION_NAME,
                title=f"VMRay Threat Identifiers for Sample {self.sample_id}",
                content=message,
                entity_identifier="",
                severity=1,
                insight_type=InsightType.General,
            )
        except Exception as err:
            message = f"Insight creation failed. Error: {err}"
            self.logger.error(message)
            self.output_message += f" WARNING: {message}"

    def _fetch_webif_url(self) -> str | None:
        """Best-effort lookup of the sample's VMRay link; failing to find it must not fail the action."""
        try:
            sample_data = self.api_client.parse_sample_data(self.api_client.get_sample(self.sample_id, sample_id=True))
            return sample_data.get("sample_webif_url")
        except Exception as err:
            self.logger.error(f"Couldn't resolve sample webif URL for {self.sample_id}. Error: {err}")
            return None


def main() -> None:
    """Run the Get Sample VTIs action."""
    GetSampleVtis().run()


if __name__ == "__main__":
    main()
