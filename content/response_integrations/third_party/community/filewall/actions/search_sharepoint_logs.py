from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.base_action import SearchAction
from ..core.constants import INTEGRATION_IDENTIFIER

if TYPE_CHECKING:
    import datetime as dt

    from TIPCommon.types import SingleJson


class SearchSharePointLogs(SearchAction):
    record_name = "SharePoint file logs"

    def __init__(self) -> None:
        super().__init__(f"{INTEGRATION_IDENTIFIER} - Search SharePoint Logs")
        self.error_output_message = "Failed to search the SharePoint file logs."

    def _search(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        return self.api_client.search_sharepoint_logs(start, end, limit)


def main() -> None:
    SearchSharePointLogs().run()


if __name__ == "__main__":
    main()
