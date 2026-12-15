"""Enrich Domain: adds Vision's view of each Domain and URL entity (risk, tags, DGA score, hosting, registrar)."""

from __future__ import annotations

from soar_sdk.SiemplifyDataModel import DomainEntityInfo
from TIPCommon.base.action import EntityTypesEnum

from ..core.base_action import BaseEnrichAction
from ..core.constants import ENRICH_DOMAIN_SCRIPT_NAME
from ..core.enrichment import domain_insight, domain_properties, domain_result
from ..core.exceptions import VisionNotFoundError
from ..core.intel import domain_profile_matches, normalise_domain, read_domain_profile
from ..core.snapshot import URL_ENTITY_TYPES, url_host


class EnrichDomain(BaseEnrichAction):
    skipped_label = "domains"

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
        self._record_enrichment(
            current_entity, domain_properties(facts), domain_result(facts), domain_insight(facts), facts.high
        )


def main() -> None:
    EnrichDomain(ENRICH_DOMAIN_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
