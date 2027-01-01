from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.base_action import SearchAction
from ..core.constants import INTEGRATION_IDENTIFIER

if TYPE_CHECKING:
    import datetime as dt

    from TIPCommon.types import SingleJson


class SearchLinkClicks(SearchAction):
    record_name = "link clicks"

    def __init__(self) -> None:
        super().__init__(f"{INTEGRATION_IDENTIFIER} - Search Link Clicks")
        self.error_output_message = "Failed to search the link clicks."

    def _search(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        return self.api_client.search_link_clicks(start, end, limit)


def main() -> None:
    SearchLinkClicks().run()


if __name__ == "__main__":
    main()
