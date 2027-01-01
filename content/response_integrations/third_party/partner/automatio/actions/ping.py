"""Ping: checks that Automatio accepts the configured API key."""

from __future__ import annotations

from ..core.base_action import AutomatioAction
from ..core.constants import INTEGRATION_DISPLAY_NAME, PING_SCRIPT_NAME
from ..core.exceptions import AutomatioError


class Ping(AutomatioAction):
    def _perform_action(self, _: object = None) -> None:
        try:
            self.api_client.test_connectivity()
        except AutomatioError as e:
            self.error_output_message = f"Failed to connect to the {INTEGRATION_DISPLAY_NAME} server! Error is {e}"
            raise
        self.output_message = (
            f"Successfully connected to the {INTEGRATION_DISPLAY_NAME} server with the provided connection parameters!"
        )


def main() -> None:
    Ping(PING_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
