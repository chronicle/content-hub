from __future__ import annotations


class StubLogger:
    """In-memory stand-in for SiemplifyLogger; records messages per level."""

    def __init__(self) -> None:
        self.messages: dict[str, list[str]] = {
            "info": [],
            "warn": [],
            "error": [],
            "exception": [],
            "debug": [],
        }

    def _record(self, level: str, msg: object, *args: object, **kwargs: object) -> None:
        self.messages[level].append(str(msg))

    def info(self, msg: object, *args: object, **kwargs: object) -> None:
        self._record("info", msg)

    def warn(self, msg: object, *args: object, **kwargs: object) -> None:
        self._record("warn", msg)

    warning = warn

    def error(self, msg: object, *args: object, **kwargs: object) -> None:
        self._record("error", msg)

    def exception(self, msg: object, *args: object, **kwargs: object) -> None:
        self._record("exception", msg)

    def debug(self, msg: object, *args: object, **kwargs: object) -> None:
        self._record("debug", msg)
