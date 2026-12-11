"""Enrich Domain: adds Vision's view of each Domain and URL entity (risk, tags, DGA score, hosting, registrar)."""

from __future__ import annotations

from soar_sdk.SiemplifyDataModel import DomainEntityInfo
from TIPCommon.base.action import Action, EntityInsight, EntityTypesEnum
from TIPCommon.extraction import extract_action_param

from ..core.config import read_config
from ..core.constants import ENRICH_DOMAIN_SCRIPT_NAME, INTEGRATION_DISPLAY_NAME, INTEGRATION_IDENTIFIER
from ..core.enrichment import domain_insight, domain_properties, domain_result
from ..core.intel import domain_profile_matches, normalise_domain, read_domain_profile
from ..core.snapshot import URL_ENTITY_TYPES, url_host
from ..core.vision_client import VisionAuthError, VisionClient, VisionNotFoundError


class EnrichDomain(Action):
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

    def _init_api_clients(self) -> VisionClient:
        return VisionClient(read_config(self.soar_action))

    def _get_entity_types(self) -> list[EntityTypesEnum]:
        return [EntityTypesEnum.DOMAIN, EntityTypesEnum.URL]

    def _perform_action(self, current_entity: DomainEntityInfo) -> None:
        identifier = current_entity.identifier
        if current_entity.entity_type in URL_ENTITY_TYPES:
            identifier = url_host(identifier)
        value = normalise_domain(identifier)
        if not value:
            self.skipped.append(current_entity.identifier)
            return
        try:
            profile = self.api_client.get_domain_profile(value)
        except VisionNotFoundError:
            self.not_found.append(current_entity.identifier)
            return
        if not domain_profile_matches(value, profile):
            self.not_found.append(current_entity.identifier)
            return
        facts = read_domain_profile(value, profile)
        current_entity.additional_properties.update(domain_properties(facts))
        current_entity.is_enriched = True
        if facts.high:
            current_entity.is_suspicious = True
        self.entities_to_update.append(current_entity)
        self.json_results[current_entity.identifier] = domain_result(facts)
        if self.params.create_insight:
            self.entity_insights.append(
                EntityInsight(entity=current_entity, message=domain_insight(facts), triggered_by=INTEGRATION_IDENTIFIER)
            )
        self.enriched.append(current_entity.identifier)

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
            messages.append(f"Not domains, not looked up: {', '.join(self.skipped)}")
        if self.failed:
            messages.append(
                f"Action wasn't able to enrich the following entities using {INTEGRATION_DISPLAY_NAME}: "
                f"{', '.join(self.failed)}"
            )
        if not self.enriched:
            messages.append("None of the provided entities were enriched.")
        self.output_message = "\n".join(messages)
        self.result_value = bool(self.enriched)


def main() -> None:
    EnrichDomain(ENRICH_DOMAIN_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
