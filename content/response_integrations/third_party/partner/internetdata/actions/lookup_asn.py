"""Lookup ASN: an AS by its number."""

from __future__ import annotations

import re

from TIPCommon.extraction import extract_action_param

from ..core.base_action import LookupAction
from ..core.lookups import listed

AS_NUMBER: re.Pattern[str] = re.compile(r"(?:AS)?\s*(\d{1,10})", re.IGNORECASE)


def read(text: str) -> str | None:
    match = AS_NUMBER.fullmatch(text.strip())
    return str(int(match.group(1))) if match else None


class LookupAsn(LookupAction):
    skipped_label = "No AS number, such as AS15169"

    def _extract_action_parameters(self) -> None:
        self.params.numbers = listed(
            extract_action_param(self.soar_action, param_name="AS Numbers", input_type=str, is_mandatory=True)
        )

    def _perform_action(self, _: object = None) -> None:
        self._look_up(self.params.numbers, read, self.api_client.asn)


def main() -> None:
    LookupAsn("Lookup ASN").run()


if __name__ == "__main__":
    main()
