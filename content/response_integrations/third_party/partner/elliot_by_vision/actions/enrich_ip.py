"""Enrich IP: adds Vision's view of each public IP Address entity (risk, class, role, owner, sensor activity)."""

from __future__ import annotations

from soar_sdk.SiemplifyDataModel import DomainEntityInfo
from TIPCommon.base.action import EntityTypesEnum

from ..core.base_action import BaseEnrichAction
from ..core.constants import ENRICH_IP_SCRIPT_NAME
from ..core.enrichment import ip_insight, ip_properties, ip_result
from ..core.exceptions import VisionNotFoundError
from ..core.intel import is_public_ip, read_ip_profile


class EnrichIp(BaseEnrichAction):
    skipped_label = "public addresses"

    def _get_entity_types(self) -> list[EntityTypesEnum]:
        return [EntityTypesEnum.ADDRESS]

    def _perform_action(self, current_entity: DomainEntityInfo) -> None:
        value = current_entity.identifier.strip().lower()
        if not is_public_ip(value):
            self.skipped.append(current_entity.identifier)
            return
        try:
            profile = self.api_client.get_ip_profile(value)
        except VisionNotFoundError:
            self.not_found.append(current_entity.identifier)
            return
        facts = read_ip_profile(value, profile)
        self._record_enrichment(current_entity, ip_properties(facts), ip_result(facts), ip_insight(facts), facts.high)


def main() -> None:
    EnrichIp(ENRICH_IP_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
