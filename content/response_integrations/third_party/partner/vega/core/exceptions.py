"""Typed exceptions for Vega API interactions."""

from __future__ import annotations


class VegaException(Exception):
    """General exception for Vega manager operations."""


class VegaValidationException(VegaException):
    """Invalid configuration or request payload."""


class VegaBadRequestException(VegaException):
    """HTTP 400 from Vega."""


class VegaUnauthorizedException(VegaException):
    """HTTP 401 from Vega."""


class VegaForbiddenException(VegaException):
    """HTTP 403 from Vega."""


class VegaNotFoundException(VegaException):
    """HTTP 404 from Vega."""


class VegaRateLimitException(VegaException):
    """HTTP 429 after bounded retries."""


class VegaUnavailableException(VegaException):
    """Vega could not be reached or answered with a server error. Nothing is wrong with the request itself."""


class VegaTimeoutException(VegaUnavailableException):
    """Connect or read timeout."""


class VegaConnectionException(VegaValidationException, VegaUnavailableException):
    """No connection to the API root: a wrong address, or Vega is unreachable."""


class VegaDeadlineException(VegaException):
    """The script's own time limit was reached before the request could be sent."""
