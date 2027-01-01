"""Helpers shared by the enrichment action tests (Enrich IoC, Get Risk Score, Search Compromised Email, Search CVE)."""

from __future__ import annotations

import time

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata

from ..common import CONFIG_PATH
from ..conftest import PlatformWrites
from ..core.session import GroupIBTISession, query_params

# The stable result schema of the lookup actions (Enrich IoC / Email / CVE).
STABLE_KEYS = {
    "entity",
    "value",
    "entity_type",
    "found",
    "score",
    "score_source",
    "classification",
    "score_note",
    "is_suspicious",
    "threshold",
    "collections",
    "context",
    "portal_link",
    "notes",
    "records",
}
# The stable result schema of Get Risk Score.
SCORE_KEYS = {
    "entity",
    "value",
    "entity_type",
    "host",
    "score",
    "score_source",
    "classification",
    "score_note",
    "is_suspicious",
    "threshold",
    "notes",
}

# A platform deadline that has already passed: the first entity is still processed, no further one.
EXPIRED_DEADLINE = {"execution_deadline_unix_time_ms": 1}


def run(module, entities, params=None, input_context=None):
    set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters=params or {},
        entities=entities,
        input_context=input_context,
    )(module.main)()


class FakeClock:
    """A monotonic clock the test advances by hand (``gib.on_updated`` ticks it per feed request)."""

    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now

    def ticker(self, seconds: float):
        def tick() -> None:
            self.now += seconds

        return tick


def deadline_in(seconds: float) -> dict:
    return {"execution_deadline_unix_time_ms": int((time.time() + seconds) * 1000)}


def platform_props(platform: PlatformWrites, item: dict) -> dict:
    """The properties written onto the entity behind a result item (identifiers are uppercased by the platform)."""
    return next(
        e.additional_properties for e in platform.updated_entities if e.identifier.lower() == item["entity"].lower()
    )


def lookups(gib_session: GroupIBTISession, collection: str) -> list[str]:
    """The ``q`` of every GET <collection>/updated, in order (two per hit: the page and the terminal page)."""
    return [
        query_params(r.request)["q"]
        for r in gib_session.request_history
        if r.request.url.path.endswith(f"/{collection}/updated")
    ]


def entity(action_output: MockActionOutput, index: int = 0) -> dict:
    return action_output.results.json_output.json_result["entities"][index]


def run_with_global_search(module, entities, params=None, input_context=None):
    """The older Search TI suites pin the ``/search`` path, which is
    behind ``Also ask global search`` - they run with the option on (a test's own value wins). Other actions run as
    is."""
    if module.__name__.rsplit(".", 1)[-1] == "search_ti":
        params = {"Also ask global search": "true", **(params or {})}
    run(module, entities, params, input_context)
