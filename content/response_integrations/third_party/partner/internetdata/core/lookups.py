"""One run's lookups, from the values asked about to what came of each."""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING

from .exceptions import InternetDataAccountError, InternetDataError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from TIPCommon.types import SingleJson


def listed(text: str | None) -> list[str]:
    """A comma-separated parameter's values, each once."""
    return list(dict.fromkeys(part.strip() for part in (text or "").split(",") if part.strip()))


@dataclasses.dataclass(slots=True)
class Lookups:
    """What came of a run, each answer by the text it was asked by: a playbook finds an entity's result by name."""

    answers: dict[str, SingleJson] = dataclasses.field(default_factory=dict)
    skipped: list[str] = dataclasses.field(default_factory=list)
    failed: list[str] = dataclasses.field(default_factory=list)
    unasked: list[str] = dataclasses.field(default_factory=list)
    stopped: str = ""

    def report(self, skipped_label: str) -> str:
        """The action's message: what was looked up, and what wasn't and why."""
        found = f"Looked up with InternetData: {', '.join(self.answers)}." if self.answers else "Nothing was looked up."
        lines = [found]
        if self.skipped:
            lines.append(f"{skipped_label}: {', '.join(self.skipped)}.")
        if self.failed:
            lines.append(f"Failed: {'; '.join(self.failed)}.")
        if self.stopped:
            lines.append(f"Stopped: {self.stopped} Not looked up: {', '.join(self.unasked)}.")
        return "\n".join(lines)


def look_up(asked: Iterable[str], read: Callable[[str], str | None], ask: Callable[[str], SingleJson]) -> Lookups:
    """Looks each value up once, however it is spelled, and stops at a failure every other lookup would have."""
    done = Lookups()
    by_value: dict[str, SingleJson | str] = {}
    for text in dict.fromkeys(asked):
        value = read(text)
        if value is None:
            done.skipped.append(text)
            continue
        if value not in by_value:
            if done.stopped:
                done.unasked.append(text)
                continue
            try:
                by_value[value] = ask(value)
            except InternetDataAccountError as error:
                done.stopped = str(error)
                done.unasked.append(text)
                continue
            except InternetDataError as error:
                by_value[value] = str(error)
        answer = by_value[value]
        if isinstance(answer, str):
            done.failed.append(f"{text}: {answer}")
        else:
            done.answers[text] = answer
    return done
