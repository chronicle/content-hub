from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.base_action import SearchAction
from ..core.constants import INTEGRATION_IDENTIFIER

if TYPE_CHECKING:
    import datetime as dt

    from TIPCommon.types import SingleJson


class SearchPhishingReports(SearchAction):
    record_name = "phishing reports"

    def __init__(self) -> None:
        super().__init__(f"{INTEGRATION_IDENTIFIER} - Search Phishing Reports")
        self.error_output_message = "Failed to search the phishing reports."

    def _search(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        return self.api_client.search_phishing_reports(start, end, limit)


def main() -> None:
    SearchPhishingReports().run()


if __name__ == "__main__":
    main()
