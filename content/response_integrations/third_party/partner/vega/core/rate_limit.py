"""Stay inside Vega's request limit: pace requests, and wait out a refusal."""

from __future__ import annotations

import math
import time
from collections import deque
from typing import TYPE_CHECKING

from .constants import (
    MAX_CONSECUTIVE_429,
    MSG_RATE_LIMIT,
    RATE_LIMIT_FALLBACK_WAIT_SECONDS,
    RATE_LIMIT_MAX_WAIT_SECONDS,
)
from .exceptions import VegaDeadlineException, VegaRateLimitException

if TYPE_CHECKING:
    from collections.abc import Callable

_WINDOW_SECONDS = 60.0


class RequestPacer:
    """Spread requests so one script never sends more than its share per minute.

    Vega counts requests per organization, across every access key, so a
    script that bursts takes the budget of everything else that calls Vega.
    """

    def __init__(
        self,
        per_minute: int = 0,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._per_minute = max(int(per_minute or 0), 0)
        self._clock = clock
        self._sleeper = sleeper
        self._sent: deque[float] = deque()

    def wait(self, deadline: float | None = None) -> None:
        if not self._per_minute:
            return
        now = self._clock()
        self._forget_before(now - _WINDOW_SECONDS)
        if len(self._sent) >= self._per_minute:
            delay = max(self._sent[0] + _WINDOW_SECONDS - now, 0.0)
            if deadline is not None and now + delay >= deadline:
                raise VegaDeadlineException(
                    "Stopped before the time limit of this run: the next Vega request had to wait for the request "
                    "budget."
                )
            self._sleeper(delay)
            now = max(self._clock(), now + delay)
            self._forget_before(now - _WINDOW_SECONDS)
        self._sent.append(now)

    def _forget_before(self, horizon: float) -> None:
        while self._sent and self._sent[0] <= horizon:
            self._sent.popleft()


class RateLimitController:
    """Wait retryAfter (or fallback) on consecutive rate limits; give up after max hits."""

    def __init__(
        self,
        sleeper: Callable[[float], None] = time.sleep,
        fallback_wait: int = RATE_LIMIT_FALLBACK_WAIT_SECONDS,
        max_consecutive: int = MAX_CONSECUTIVE_429,
    ) -> None:
        self._sleeper = sleeper
        self._fallback_wait = max(int(fallback_wait), 1)
        self._max_consecutive = max_consecutive
        self.consecutive = 0
        self._refused_inside = 0

    def on_success(self) -> None:
        self.consecutive = 0

    def on_answer(self) -> None:
        """The answer held what was asked for."""
        self._refused_inside = 0

    def on_refusal_inside_answer(self, wait_seconds: int | None = None, remaining_seconds: float | None = None) -> int:
        """A refusal Vega wrote into an otherwise good answer. Counted apart: the request itself went well, which
        starts the other count anew each time."""
        self._refused_inside += 1
        if self._refused_inside >= self._max_consecutive:
            self._refused_inside = 0
            raise VegaRateLimitException(MSG_RATE_LIMIT)
        return self.on_429(wait_seconds, remaining_seconds)

    def on_429(self, wait_seconds: int | None = None, remaining_seconds: float | None = None) -> int:
        self.consecutive += 1
        if self.consecutive >= self._max_consecutive:
            raise VegaRateLimitException(MSG_RATE_LIMIT)
        try:
            parsed = int(wait_seconds) if wait_seconds is not None else None
        except (TypeError, ValueError):
            parsed = None
        wait = parsed if parsed is not None and parsed > 0 else self._fallback_wait
        # An action has no time limit of its own to compare with: a very long wait would hold it until SecOps
        # ends it.
        longest = RATE_LIMIT_MAX_WAIT_SECONDS + 1 if remaining_seconds is None else remaining_seconds
        if wait >= longest:
            raise VegaRateLimitException(MSG_RATE_LIMIT)
        self._sleeper(wait)
        return wait


_RATE_LIMIT_CODES = frozenset({"toomanyrequests", "requestratelimited"})


def is_rate_limit_message(value: object) -> bool:
    """True for Vega HTTP 429 text and GraphQL 'Rate limit exceeded' bodies."""
    text = str(value or "").strip().lower()
    if not text:
        return False
    return "rate limit" in text or "too many requests" in text


def _rate_limit_code_token(value: object) -> str:
    return str(value or "").strip().lower().replace("-", "").replace("_", "")


def is_rate_limit_error(error: object) -> bool:
    """True for Vega rate limits via stable codes or message text."""
    if isinstance(error, dict):
        extensions = error.get("extensions") if isinstance(error.get("extensions"), dict) else {}
        for raw in (
            error.get("code"),
            error.get("error_code_name"),
            extensions.get("code"),
            extensions.get("error_code_name"),
        ):
            if _rate_limit_code_token(raw) in _RATE_LIMIT_CODES:
                return True
        return is_rate_limit_message(error.get("message") or error.get("code"))
    return is_rate_limit_message(error)


def parse_retry_after_seconds(value: object) -> int | None:
    """Parse a positive retry-after delay in seconds, or None if missing/invalid."""
    try:
        seconds = float(str(value).strip())
    except ValueError:
        return None
    return math.ceil(seconds) if math.isfinite(seconds) and seconds > 0 else None


def retry_after_from_error(error: object) -> int | None:
    """Read extensions.retryAfter (or close aliases) from a Vega error object."""
    if not isinstance(error, dict):
        return None
    extensions = error.get("extensions") if isinstance(error.get("extensions"), dict) else {}
    for value in (
        extensions.get("retryAfter"),
        extensions.get("retry_after"),
        error.get("retryAfter"),
        error.get("retry_after"),
    ):
        parsed = parse_retry_after_seconds(value)
        if parsed is not None:
            return parsed
    return None


def retry_after_from_response(response: object) -> int | None:
    """Read Retry-After from an HTTP 429 response header, then body fallbacks."""
    headers = getattr(response, "headers", None) or {}
    try:
        header_value = headers.get("Retry-After") or headers.get("retry-after")
    except Exception:
        header_value = None
    parsed = parse_retry_after_seconds(header_value)
    if parsed is not None:
        return parsed
    try:
        payload = response.json()
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    error = payload.get("error")
    if isinstance(error, dict):
        return retry_after_from_error(error)
    errors = payload.get("errors")
    if isinstance(errors, list) and errors and isinstance(errors[0], dict):
        return retry_after_from_error(errors[0])
    return None
