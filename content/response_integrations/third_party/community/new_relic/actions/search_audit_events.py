from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.base_action import SearchAction
from ..core.constants import INTEGRATION_IDENTIFIER

if TYPE_CHECKING:
    import datetime as dt

    from TIPCommon.types import SingleJson


class SearchAuditEvents(SearchAction):
    record_name = "audit events"

    def __init__(self) -> None:
        super().__init__(f"{INTEGRATION_IDENTIFIER} - Search Audit Events")
        self.error_output_message = "Failed to search the audit events."

    def _search(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        return self.api_client.search_audit_events(start, end, limit)


def main() -> None:
    SearchAuditEvents().run()


if __name__ == "__main__":
    main()
