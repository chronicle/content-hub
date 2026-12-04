"""Domain exceptions raised by the SpyCloud Enterprise integration."""

from __future__ import annotations


class SpyCloudException(Exception):
    """General exception for SpyCloud API failures."""


class SpyCloudInvalidCursorException(SpyCloudException):
    """Raised when SpyCloud rejects a pagination cursor (HTTP 400).

    SpyCloud reports it as, for example, "Invalid parameter: 'cursor'. Cursor not
    found.". Cursors are short-lived server-side handles. A resumable drain that
    persists one across connector cycles must be able to recognize this specific
    failure and restart the current window from its start, rather than re-sending a
    dead cursor on every subsequent cycle.
    """
