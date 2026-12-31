"""Shared lifecycle for VectraRUX actions.

`VectraRUXBaseAction` owns everything that used to be copy-pasted into every
action script: reading the integration configuration, building the
`VectraRUXManager`, translating exceptions into the user-facing output
message, and ending the action. A concrete action only implements:

- `_extract_action_parameters` - read its own action parameters.
- `_validate_params` - validate/convert them (optional).
- `_perform_action` - call the manager and set `output_message` / results.
"""
from __future__ import annotations

import json
from typing import Any

from TIPCommon.base.action import Action, ExecutionState
from TIPCommon.exceptions import ActionSetupError

from .constants import COMMON_ACTION_ERROR_MESSAGE
from .UtilsManager import get_integration_params
from .VectraRUXExceptions import ItemNotFoundException, VectraRUXException
from .VectraRUXManager import VectraRUXManager


class VectraRUXBaseAction(Action):
    """Base class for VectraRUX actions.

    Class Attributes:
        ITEM_NOT_FOUND_MESSAGE: Optional message template used when the API
            reports that the requested item does not exist. `{entity_id}` is
            replaced with the action's `entity_id` attribute. When empty, the
            exception's own message is used.
    """

    ITEM_NOT_FOUND_MESSAGE: str = ""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.api_root: str = ""
        self.client_id: str = ""
        self.client_secret: str = ""
        self.entity_id: Any = None
        self._failure_message: str | None = None

    @property
    def manager(self) -> VectraRUXManager:
        """The `VectraRUXManager` built by `_init_api_clients`."""
        return self.api_client

    # ==================== Lifecycle hooks ==================== #

    def _extract_action_parameters(self) -> None:
        """Read the integration configuration shared by every action.

        Subclasses must call `super()._extract_action_parameters()` first,
        then read their own action parameters.
        """
        self.api_root, self.client_id, self.client_secret = get_integration_params(
            self.soar_action,
        )

    def _init_api_clients(self) -> VectraRUXManager:
        return VectraRUXManager(
            self.api_root,
            self.client_id,
            self.client_secret,
            siemplify=self.soar_action,
        )

    def _finalize_action_on_failure(self, error: Exception) -> None:
        """Work out the user-facing message for `error`.

        The base `Action` formats failures as `"<error_output_message>\\nReason:
        <error>"`; the integration's contract is a single exact message per
        error type, so the message is kept here and applied in `_finalize`.
        """
        self._failure_message = self._get_failure_message(self._unwrap(error))
        self.error_output_message = self._failure_message

    def _finalize(self) -> None:
        if self._failure_message is not None:
            self.output_message = self._failure_message

    # ==================== Helpers for subclasses ==================== #

    def _get_failure_message(self, error: Exception) -> str:
        if isinstance(error, ItemNotFoundException) and self.ITEM_NOT_FOUND_MESSAGE:
            return self.ITEM_NOT_FOUND_MESSAGE.format(entity_id=self.entity_id)

        if isinstance(error, VectraRUXException):
            return str(error)

        return COMMON_ACTION_ERROR_MESSAGE.format(self.name, error)

    @staticmethod
    def _unwrap(error: Exception) -> Exception:
        """Return the original error that `Action.run` wrapped during setup."""
        while isinstance(error, ActionSetupError) and error.__cause__ is not None:
            error = error.__cause__
        return error

    def _fail(self, message: str) -> None:
        """Mark the action as failed with `message` without raising."""
        self.output_message = message
        self.result_value = False
        self.execution_state = ExecutionState.FAILED

    def _add_json_result(self, data: Any, indent: int | None = 4) -> None:
        """Attach `data` to the action result as a JSON string."""
        self.soar_action.result.add_result_json(json.dumps(data, indent=indent))
