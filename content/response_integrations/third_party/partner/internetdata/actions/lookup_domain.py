"""Lookup Domain: whether each domain is registered, and which DNS records it has."""

from __future__ import annotations

import re

from soar_sdk.SiemplifyDataModel import EntityTypes
from TIPCommon.extraction import extract_action_param

from ..core.base_action import LookupAction
from ..core.lookups import listed

DOMAIN_TYPES: tuple[str, ...] = (EntityTypes.DOMAIN, EntityTypes.SOURCEDOMAIN, EntityTypes.DESTINATIONDOMAIN)
ASCII_DOMAIN: re.Pattern[str] = re.compile(
    r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}"
)
# A name in another alphabet, which the API reads as its xn-- form.
OTHER_DOMAIN: re.Pattern[str] = re.compile(r"[^\s/@:?#%\\]+\.[^\s/@:?#%\\.]+")


def read(text: str) -> str | None:
    name = text.strip().lower().rstrip(".")
    # An address has dots too, and the API would answer it as an address.
    if name.rsplit(".", 1)[-1].isdigit():
        return None
    return name if (ASCII_DOMAIN if name.isascii() else OTHER_DOMAIN).fullmatch(name) else None


class LookupDomain(LookupAction):
    skipped_label = "No domain name, such as example.com"

    def _extract_action_parameters(self) -> None:
        self.params.domains = listed(extract_action_param(self.soar_action, param_name="Domains", input_type=str))

    def _perform_action(self, _: object = None) -> None:
        entities = [entity for entity in self.soar_action.target_entities if entity.entity_type in DOMAIN_TYPES]
        self._look_up(self.params.domains + [entity.identifier for entity in entities], read, self.api_client.domain)


def main() -> None:
    LookupDomain("Lookup Domain").run()


if __name__ == "__main__":
    main()
