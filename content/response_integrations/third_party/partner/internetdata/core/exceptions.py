"""What can go wrong in a lookup."""

from __future__ import annotations


class InternetDataError(Exception):
    """A lookup that failed for what was asked about."""


class InternetDataAccountError(InternetDataError):
    """A failure every other lookup on the same key would have too."""
