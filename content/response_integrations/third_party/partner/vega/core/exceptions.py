"""Typed exceptions for Vega API interactions."""

from __future__ import annotations

import re

_EMAIL_RE = re.compile(r"([A-Za-z0-9])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def mask_emails(text: object) -> str:
    """``dana@example.com`` as ``d***@example.com``: enough to tell who is meant, and no address in a log."""
    return _EMAIL_RE.sub(r"\1***@\2", str(text or "").strip())


class VegaException(Exception):
    """General exception for Vega manager operations. Vega's messages repeat what they were asked, emails too."""

    def __init__(self, message: object = "") -> None:
        super().__init__(mask_emails(message))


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


class VegaFeedException(VegaException):
    """Vega's list of changes went back in time or repeated itself, so it cannot be followed further."""


# Errors that say nothing about the ids asked for: credentials, the request budget, Vega being down, the run's time.
NOT_ABOUT_THE_REQUEST = (
    VegaUnauthorizedException,
    VegaForbiddenException,
    VegaRateLimitException,
    VegaUnavailableException,
    VegaDeadlineException,
)


class Later(Exception):
    """The case cannot be synced yet; it is tried again on a later run."""


class ClosedFirst(Later):
    """A closed case the job has never synced: decided after every other case of the run."""


class OwedWrites(Exception):
    """Some changes of the case could not be written. They are owed to the other side until they are."""


class NoCloseReason(Exception):
    """SecOps answered, but its answer does not say how the case was closed."""
