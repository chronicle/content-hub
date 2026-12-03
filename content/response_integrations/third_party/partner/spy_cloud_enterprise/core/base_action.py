"""Shared TIPCommon ``Action`` base for SpyCloud Enterprise case-reading actions."""

from __future__ import annotations

from TIPCommon.base.action import Action


class BaseAction(Action):
    """Base class for SpyCloud Enterprise actions that read exposures already on the case.

    These actions make no SpyCloud API call, so no API client is initialized. They
    report an integer ``result_value`` (a count or a 0/1 decision) that the password
    response playbooks branch on, which the TIPCommon default setter would discard
    because it only accepts ``bool``.

    Parameters are read as raw strings in ``_extract_action_parameters`` and converted
    in ``_validate_params``. ``Action.run`` lets an error raised during extraction
    escape without ending the action, whereas a validation error goes through the
    normal failure path, where ``_finalize`` can still set the result value.
    """

    def __init__(self, name: str) -> None:
        """Initialize the action and its default success and failure messages."""
        super().__init__(name)
        self.output_message = f'Successfully executed action "{name}"'
        self.error_output_message = f'Error executing action "{name}"'

    def _init_api_clients(self) -> None:
        """Skip API client setup: these actions read only the current case."""
        return None

    @property
    def result_value(self) -> bool | int:
        """The action's result value, a ``bool`` or an integer count or decision."""
        return self._result_value

    @result_value.setter
    def result_value(self, value: bool | int) -> None:
        """Set the result value, accepting integers as well as booleans."""
        if isinstance(value, (bool, int)):
            self._result_value = value

    def _extract_raw_param(self, param_name: str) -> str:
        """Read an action parameter as a stripped string, empty when it is not set."""
        raw = self.soar_action.extract_action_param(param_name=param_name, is_mandatory=False, print_value=True)
        return "" if raw is None else str(raw).strip()


def parse_bool_param(param_name: str, raw_value: str, default_value: bool) -> bool:
    """Convert a raw boolean parameter, falling back to the default when it is empty.

    Args:
        param_name: Name of the parameter, used in the error message.
        raw_value: Raw parameter value as entered by the user.
        default_value: Value returned when ``raw_value`` is empty.

    Returns:
        The parsed boolean value.

    Raises:
        ValueError: The value is neither ``true`` nor ``false``.

    """
    if not raw_value:
        return default_value
    lowered = raw_value.lower()
    if lowered not in ("true", "false"):
        raise ValueError(f'"{param_name}" must be true or false, got "{raw_value}".')
    return lowered == "true"


def parse_int_param(param_name: str, raw_value: str, default_value: int) -> int:
    """Convert a raw integer parameter, falling back to the default when it is empty.

    Args:
        param_name: Name of the parameter, used in the error message.
        raw_value: Raw parameter value as entered by the user.
        default_value: Value returned when ``raw_value`` is empty.

    Returns:
        The parsed integer value.

    Raises:
        ValueError: The value is not a whole number.

    """
    if not raw_value:
        return default_value
    try:
        return int(raw_value)
    except ValueError as error:
        raise ValueError(f'"{param_name}" must be a whole number, got "{raw_value}".') from error
