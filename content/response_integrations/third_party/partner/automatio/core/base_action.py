"""Base class of the Automatio actions."""

from __future__ import annotations

from abc import ABC
from typing import TYPE_CHECKING

from TIPCommon.base.action import Action

from .config import create_client

if TYPE_CHECKING:
    from .automatio_client import AutomatioClient


class AutomatioAction(Action, ABC):
    """An action that calls the Automatio API with the integration instance's parameters."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.error_output_message = f'Error executing action "{name}".'

    def _init_api_clients(self) -> AutomatioClient:
        return create_client(self.soar_action)
