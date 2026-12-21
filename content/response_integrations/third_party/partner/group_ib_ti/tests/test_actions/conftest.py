"""Fixtures shared by the action tests."""

from __future__ import annotations

import pytest


@pytest.fixture
def search_path_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """The older Search TI suites pin what happens to a collection that
    ``/search`` names: slug translation, the pull order, the compromised and tokenising policy, the per-collection fault
    model, the counts, the insight lines. That path runs only with ``Also ask global search`` on and *after* the
    direct target pulls. These suites keep pinning it in isolation: the option is on (``run_with_global_search``) and
    the
    target lists are emptied here, so every pull in them is one ``/search`` named. The target pulls themselves, and
    ``/search`` next to real targets, are pinned in ``test_search_ti_targets.py`` /
    ``test_search_ti_insight.py``."""
    monkeypatch.setattr("group_ib_ti.core.enrichment.SEARCH_TARGETS", {})
