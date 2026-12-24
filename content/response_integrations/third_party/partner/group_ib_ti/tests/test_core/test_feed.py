"""core/feed.py: the per-feed cap table and the drain loop."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from group_ib_ti.core.feed import FEED_LIMITS, clamp_limit, drain, raw_items
from group_ib_ti.core.mapping import mapping_config


@pytest.mark.parametrize(
    ("collection", "requested", "expected"),
    [
        ("apt/threat", 1000, (10, True)),
        ("apt/threat", "10", (10, False)),
        ("osi/vulnerability", 501, (500, True)),
        ("osi/public_leak", 100, (10, True)),
        ("ioc/primary", 5000, (5000, False)),
        ("ioc/common", 100000, (100000, False)),  # not in the table: sent unchanged
        ("apt/threat", None, (None, False)),
        ("apt/threat", "", (None, False)),
    ],
)
def test_clamp_limit(collection, requested, expected) -> None:
    assert clamp_limit(collection, requested) == expected


def test_cap_table_names_only_known_collections() -> None:
    # Every capped feed is one the integration (or the SIEM half) knows about.
    known = set(mapping_config) | {"ioc/primary", "compromised/breacheddb", "darkweb/forums", "hi/analytic"}
    assert set(FEED_LIMITS) <= known


def _portions(*sizes: int):
    start = 0
    for n, size in enumerate(sizes, start=1):
        items = list(range(start, start + size))
        start += size
        yield SimpleNamespace(raw_dict={"items": items, "seqUpdate": 10 + n}, sequpdate=10 + n)


def test_drain_collects_every_portion_and_the_last_cursor() -> None:
    assert drain(_portions(2, 1), raw_items) == ([0, 1, 2], 12)
    assert drain(iter([]), raw_items) == ([], None)


def test_drain_stops_on_a_portion_boundary_once_max_records_is_reached() -> None:
    # Three portions of 2; a bound of 3 is reached inside portion 2, so portion 3 is never pulled
    # and the cursor returned is portion 2's - every returned record is covered by it.
    generator = _portions(2, 2, 2)
    records, cursor = drain(generator, raw_items, max_records=3)
    assert records == [0, 1, 2, 3] and cursor == 12
    assert list(generator) != []  # the third portion is still there for the next run


def test_drain_stops_when_the_deadline_has_passed(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = iter([100.0, 100.0, 200.0])  # checked once per consumed portion
    monkeypatch.setattr("group_ib_ti.core.feed._clock", lambda: next(clock))
    records, cursor = drain(_portions(1, 1, 1, 1), raw_items, deadline=150.0)
    assert records == [0, 1, 2] and cursor == 13


def test_create_update_walk_sends_hunting_rules_as_1_or_not_at_all() -> None:
    # The wrapper builds the library's walk (`create_update_walk`), and the pace is the library's own default - no
    # explicit `rate_limit_delay`.
    from group_ib_ti.core.feed import create_update_walk

    class Poller:
        def __init__(self):
            self.calls = []

        def create_update_walk(self, **kwargs):
            self.calls.append(kwargs)
            return iter([])

    poller = Poller()
    create_update_walk(poller, "osi/public_leak", sequpdate=5, limit=500, apply_hunting_rules=True)
    create_update_walk(poller, "osi/public_leak", sequpdate=5, limit=500, apply_hunting_rules=False)
    on, off = (call["request_params"] for call in poller.calls)
    assert on.apply_hunting_rules == 1
    assert off.apply_hunting_rules is None  # omitted, never 0
    assert on.limit == 10  # clamped to the osi/public_leak cap
    assert all(
        set(call) == {"collection_name", "request_params", "sequpdate"} for call in poller.calls
    )  # paging and pace: the library's defaults


def test_the_library_paces_a_walk_at_the_rate_the_integration_documents() -> None:
    # No explicit delay is set because the library's default is the same one request a second; a
    # library change of that default must be looked at, not inherited silently.
    from ciaops.const import TIRequestConsts

    from group_ib_ti.core.config import Config

    assert TIRequestConsts.RATE_LIMIT_DELAY == Config.API_RATE_LIMIT_DELAY == 1
