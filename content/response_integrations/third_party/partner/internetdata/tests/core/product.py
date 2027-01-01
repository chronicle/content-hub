from __future__ import annotations

import dataclasses


@dataclasses.dataclass(slots=True)
class InternetData:
    """The API stood in for: what each path answers, and every request it was sent."""

    answers: dict[str, tuple[int, dict]] = dataclasses.field(default_factory=dict)
    asked: list[str] = dataclasses.field(default_factory=list)
    # Paths the API is too busy for once, naming a wait of a second.
    busy: list[str] = dataclasses.field(default_factory=list)
    refuses_insights: bool = False
    updated: int = 0

    def answer(self, path: str) -> tuple[int, dict]:
        self.asked.append(path)
        return self.answers.get(path, (404, {"error": "not found"}))
