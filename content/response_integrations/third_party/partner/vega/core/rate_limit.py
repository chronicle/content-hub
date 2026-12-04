"""Wait for Vega rate limits using API retryAfter, with a fixed fallback."""

from __future__ import annotations

import time

from .constants import (
    MAX_CONSECUTIVE_429,
    MSG_RATE_LIMIT,
    RATE_LIMIT_FALLBACK_WAIT_SECONDS,
)
from .exceptions import VegaRateLimitException


class RateLimitController:
    """Wait retryAfter (or fallback) on consecutive rate limits; give up after max hits."""

    def __init__(
        self,
        sleeper=time.sleep,
        fallback_wait: int = RATE_LIMIT_FALLBACK_WAIT_SECONDS,
        max_consecutive: int = MAX_CONSECUTIVE_429,
    ) -> None:
        self._sleeper = sleeper
        self._fallback_wait = max(int(fallback_wait), 1)
        self._max_consecutive = max_consecutive
        self.consecutive = 0

    def on_success(self) -> None:
        self.consecutive = 0

    def on_429(self, wait_seconds: int | None = None) -> int:
        self.consecutive += 1
        if self.consecutive >= self._max_consecutive:
            raise VegaRateLimitException(MSG_RATE_LIMIT)
        try:
            parsed = int(wait_seconds) if wait_seconds is not None else None
        except (TypeError, ValueError):
            parsed = None
        wait = parsed if parsed is not None and parsed > 0 else self._fallback_wait
        self._sleeper(wait)
        return wait
