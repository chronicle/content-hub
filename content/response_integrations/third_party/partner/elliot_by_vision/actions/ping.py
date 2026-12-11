"""Ping: checks that the Vision API accepts the configured API key."""

from __future__ import annotations

from TIPCommon.base.action import Action

from ..core.config import read_config
from ..core.constants import INTEGRATION_DISPLAY_NAME, PING_SCRIPT_NAME
from ..core.vision_client import VisionApiError, VisionClient


class Ping(Action):
    def _init_api_clients(self) -> VisionClient:
        return VisionClient(read_config(self.soar_action))

    def _perform_action(self, _=None) -> None:
        try:
            self.api_client.test_connectivity()
        except VisionApiError as e:
            self.error_output_message = f"Failed to connect to the {INTEGRATION_DISPLAY_NAME} server! Error is {e}"
            raise
        self.output_message = (
            f"Successfully connected to the {INTEGRATION_DISPLAY_NAME} server with the provided connection parameters!"
        )


def main() -> None:
    Ping(PING_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
