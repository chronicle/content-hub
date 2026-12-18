"""Base classes shared by the Elliot by Vision actions."""

from __future__ import annotations

from soar_sdk.SiemplifyDataModel import DomainEntityInfo
from TIPCommon.base.action import Action, EntityInsight
from TIPCommon.extraction import extract_action_param
from TIPCommon.types import SingleJson

from .config import read_config
from .constants import INTEGRATION_DISPLAY_NAME, INTEGRATION_IDENTIFIER
from .exceptions import VisionAuthError
from .vision_client import VisionClient


class BaseVisionAction(Action):
    """An action that calls the Vision API with the integration instance's parameters."""

    def _init_api_clients(self) -> VisionClient:
        return VisionClient(read_config(self.soar_action))


class BaseEnrichAction(BaseVisionAction):
    """The shared flow of Enrich IP and Enrich Domain: one Vision lookup per entity, one summary message.

    Subclasses look the entity up in `_perform_action` and call `_record_enrichment` with the result.
    """

    # Completes "Not ..., not looked up:" in the output message for entities of the wrong shape.
    skipped_label = "valid values"

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.enriched: list[str] = []
        self.not_found: list[str] = []
        self.skipped: list[str] = []
        self.failed: list[str] = []

    def _extract_action_parameters(self) -> None:
        self.params.create_insight = extract_action_param(
            self.soar_action, param_name="Create Insight", default_value=True, input_type=bool
        )

    def _record_enrichment(
        self, entity: DomainEntityInfo, properties: SingleJson, result: SingleJson, insight: str, high: bool
    ) -> None:
        """Write the enrichment to the entity, the JSON result and, when enabled, an entity insight."""
        entity.additional_properties.update(properties)
        entity.is_enriched = True
        if high:
            entity.is_suspicious = True
        self.entities_to_update.append(entity)
        self.json_results[entity.identifier] = result
        if self.params.create_insight:
            self.entity_insights.append(
                EntityInsight(entity=entity, message=insight, triggered_by=INTEGRATION_IDENTIFIER)
            )
        self.enriched.append(entity.identifier)

    def _on_entity_failure(self, current_entity: DomainEntityInfo, error: Exception) -> None:
        if isinstance(error, VisionAuthError):
            raise error
        self.failed.append(current_entity.identifier)

    def _finalize_action_on_success(self) -> None:
        messages = []
        if self.enriched:
            messages.append(
                f"Successfully enriched the following entities using {INTEGRATION_DISPLAY_NAME}: "
                f"{', '.join(self.enriched)}"
            )
        if self.not_found:
            messages.append(f"{INTEGRATION_DISPLAY_NAME} holds no profile for: {', '.join(self.not_found)}")
        if self.skipped:
            messages.append(f"Not {self.skipped_label}, not looked up: {', '.join(self.skipped)}")
        if self.failed:
            messages.append(
                f"Action wasn't able to enrich the following entities using {INTEGRATION_DISPLAY_NAME}: "
                f"{', '.join(self.failed)}"
            )
        if not self.enriched:
            messages.append("None of the provided entities were enriched.")
        self.output_message = "\n".join(messages)
        self.result_value = bool(self.enriched)
