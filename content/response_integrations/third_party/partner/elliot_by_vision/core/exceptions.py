"""Errors raised by the Vision API client."""

from __future__ import annotations


class VisionApiError(Exception):
    """The Vision API returned an error or an unreadable response."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class VisionAuthError(VisionApiError):
    """The API key was rejected."""


class VisionNotFoundError(VisionApiError):
    """Vision holds no profile for the requested value."""
