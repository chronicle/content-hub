"""Exceptions of the Automatio integration."""

from __future__ import annotations


class AutomatioError(Exception):
    """The Automatio API refused a call, failed it, or could not be reached."""


class AutomatioAuthError(AutomatioError):
    """The Automatio API does not accept the API key."""


class AutomatioParameterError(AutomatioError):
    """An action parameter has a value the action cannot use."""
