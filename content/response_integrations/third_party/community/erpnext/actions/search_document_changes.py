from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.base_action import SearchAction
from ..core.constants import INTEGRATION_IDENTIFIER

if TYPE_CHECKING:
    import datetime as dt

    from TIPCommon.types import SingleJson


class SearchDocumentChanges(SearchAction):
    record_name = "document changes"

    def __init__(self) -> None:
        super().__init__(f"{INTEGRATION_IDENTIFIER} - Search Document Changes")
        self.error_output_message = "Failed to search the document changes."

    def _search(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        return self.api_client.search_document_changes(start, end, limit)


def main() -> None:
    SearchDocumentChanges().run()


if __name__ == "__main__":
    main()
