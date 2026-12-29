"""Enrich IP: adds what InternetData knows to each public IP Address entity."""

from __future__ import annotations

from typing import TYPE_CHECKING

from soar_sdk.SiemplifyDataModel import EntityTypes
from TIPCommon.extraction import extract_action_param

from ..core.address import PREFIX, insight, is_suspicious, properties, public_address, unchecked
from ..core.base_action import LookupAction
from ..core.constants import INTEGRATION_NAME
from ..core.lookups import listed

if TYPE_CHECKING:
    from soar_sdk.SiemplifyDataModel import DomainEntityInfo
    from TIPCommon.types import SingleJson


class EnrichIp(LookupAction):
    skipped_label = "Not looked up, since each is nobody's address or none at all"
    is_skipping_fine = True

    def _extract_action_parameters(self) -> None:
        self.params.addresses = listed(
            extract_action_param(self.soar_action, param_name="IP Addresses", input_type=str)
        )
        self.params.create_insight = extract_action_param(
            self.soar_action, param_name="Create Insight", default_value=True, input_type=bool
        )

    def _perform_action(self, _: object = None) -> None:
        entities = [entity for entity in self.soar_action.target_entities if entity.entity_type == EntityTypes.ADDRESS]
        asked = [entity.identifier for entity in entities] + self.params.addresses
        done = self._look_up(asked, public_address, self.api_client.ip)
        enriched = [entity for entity in entities if entity.identifier in done.answers]
        for entity in enriched:
            _enrich(entity, done.answers[entity.identifier])
        if enriched:
            self.soar_action.update_entities(enriched)
        for entity in enriched if self.params.create_insight else []:
            self._add_insight(entity, done.answers[entity.identifier])

    def _add_insight(self, entity: DomainEntityInfo, answer: SingleJson) -> None:
        """Adds the insight here and not through `entity_insights`, where one refused would fail the whole action."""
        try:
            self.soar_action.add_entity_insight(entity, insight(answer), triggered_by=INTEGRATION_NAME)
        except Exception as error:  # noqa: BLE001 - the platform's own failure, which is no reason to lose the lookups
            self.logger.error(f"The insight on {entity.identifier} couldn't be added: {error}")


def _enrich(entity: DomainEntityInfo, answer: SingleJson) -> None:
    # What an earlier run found is no longer so, unless this key's plan left it out of the answer.
    earlier = {name: value for name, value in entity.additional_properties.items() if name.startswith(PREFIX)}
    for name in earlier:
        del entity.additional_properties[name]
    entity.additional_properties.update(properties(answer) | unchecked(answer, earlier))
    entity.is_enriched = True
    entity.is_suspicious = entity.is_suspicious or is_suspicious(answer)


def main() -> None:
    EnrichIp("Enrich IP").run()


if __name__ == "__main__":
    main()
