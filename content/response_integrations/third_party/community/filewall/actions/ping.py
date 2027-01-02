from __future__ import annotations

import datetime as dt

from ..core.base_action import FilewallAction
from ..core.constants import INTEGRATION_IDENTIFIER


class Ping(FilewallAction):
    def __init__(self) -> None:
        super().__init__(f"{INTEGRATION_IDENTIFIER} - Ping")
        self.output_message = "Successfully connected to the Filewall for Microsoft 365 server!"
        self.error_output_message = "Failed to connect to the Filewall for Microsoft 365 server!"

    def _perform_action(self, _: object = None) -> None:
        end = dt.datetime.now(dt.timezone.utc)
        self.api_client.search_exchange_logs(end - dt.timedelta(hours=1), end, 1)


def main() -> None:
    Ping().run()


if __name__ == "__main__":
    main()
