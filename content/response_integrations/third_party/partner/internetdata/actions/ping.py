"""Ping: checks the API key, and spends no lookup on it."""

from __future__ import annotations

from ..core.base_action import BaseAction


class Ping(BaseAction):
    def _perform_action(self, _: object = None) -> None:
        # The platform shows a failed connection test's log and never its message. The base class logs the reason.
        self.error_output_message = "Failed to connect to the InternetData server!"
        self.api_client.test_connectivity()
        self.output_message = (
            "Successfully connected to the InternetData server with the provided connection parameters!"
        )


def main() -> None:
    Ping("Ping").run()


if __name__ == "__main__":
    main()
