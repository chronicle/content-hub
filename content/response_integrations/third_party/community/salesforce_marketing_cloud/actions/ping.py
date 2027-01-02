from __future__ import annotations

import datetime as dt

from ..core.base_action import MarketingCloudAction
from ..core.constants import INTEGRATION_IDENTIFIER


class Ping(MarketingCloudAction):
    def __init__(self) -> None:
        super().__init__(f"{INTEGRATION_IDENTIFIER} - Ping")
        self.output_message = "Successfully connected to the Salesforce Marketing Cloud server!"
        self.error_output_message = "Failed to connect to the Salesforce Marketing Cloud server!"

    def _perform_action(self, _: object = None) -> None:
        end = dt.datetime.now(dt.timezone.utc)
        self.api_client.search_security_events(end - dt.timedelta(hours=1), end, 1)


def main() -> None:
    Ping().run()


if __name__ == "__main__":
    main()
