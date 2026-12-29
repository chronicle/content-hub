from __future__ import annotations

import dataclasses
from typing import Any


@dataclasses.dataclass(slots=True)
class WeightsAndBiases:
    """Serves the queued answers, in order."""

    _answers: list[tuple[int, Any, dict[str, str]]] = dataclasses.field(default_factory=list)

    def add_answer(self, body: Any, status: int = 200, headers: dict[str, str] | None = None) -> None:
        self._answers.append((status, body, headers or {}))

    def next_answer(self) -> tuple[int, Any, dict[str, str]]:
        status, body, headers = self._answers.pop(0)
        if isinstance(body, Exception):
            raise body
        return status, body, headers
