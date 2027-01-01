from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

TASK_ID = "6f0c1a52-0d3b-4f5e-9d55-2f6f1f6a0c11"
IMAGE_URL = "https://storage.example.com/page-screenshots/1.png"
IMAGE = b"\x89PNG made up"


@dataclasses.dataclass(slots=True)
class Automatio:
    """In-memory stand-in for the Automatio API."""

    search_results: list[SingleJson] = dataclasses.field(default_factory=list)
    page: SingleJson = dataclasses.field(default_factory=dict)
    # The states the task goes through; the last one stays.
    task_states: list[SingleJson] = dataclasses.field(default_factory=lambda: [{"status": "running"}])
    tool_error: SingleJson | None = None
    # When set, every API call gets this status and body.
    refusal: tuple[int, SingleJson | str] | None = None

    def next_task_state(self) -> SingleJson:
        state = self.task_states.pop(0) if len(self.task_states) > 1 else self.task_states[0]
        return {"jobId": TASK_ID, **state}
