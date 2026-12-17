"""Tests for the connector's checkpoint safety.

1. A publish-date window ending at ``now`` returns 0 for records SpyCloud has
   published but not yet indexed, and the checkpoint then advances past them, so
   they can never be fetched again. The window must trail ``now``.
2. Both Watchlist pulls (publish date and modification date) checkpoint only as
   far as they fetched, and the modification checkpoint is saved only after the
   records are delivered.
3. SpyCloud cursors expire after 2 minutes, so none is carried across cycles.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any

from spy_cloud_enterprise.core import SpyCloudManager as manager_module
from spy_cloud_enterprise.core.CheckpointManager import (
    DEFAULT_INGESTION_LAG_MINUTES,
    CheckpointManager,
)
from spy_cloud_enterprise.core.SpyCloudManager import (
    COLLECTION_SOURCE_FIELD,
    SOURCE_WATCHLIST_MODIFICATION,
    WATCHLIST_MODIFICATION_CHECKPOINT_KEY,
    SpyCloudManager,
)
from spy_cloud_enterprise.core.SpyCloudSDK import BaseClient, SpyCloudException

ISO = "%Y-%m-%dT%H:%M:%SZ"


def _parse(value: str) -> datetime:
    return datetime.strptime(value, ISO).replace(tzinfo=timezone.utc)


class _Logger:
    def __init__(self) -> None:
        self.messages: list[str] = []

    def _record(self, message: str) -> None:
        self.messages.append(str(message))

    info = warn = warning = error = _record


class _Siemplify:
    """Minimal stand-in for SiemplifyConnectorExecution's context-property API."""

    def __init__(self, timestamp: int = 0, context: dict[str, str] | None = None) -> None:
        self.LOGGER = _Logger()
        self.script_name = "test"
        self._timestamp = timestamp
        self._context: dict[str, str] = dict(context or {})

    def fetch_timestamp(self, **_: object) -> int:
        return self._timestamp

    def save_timestamp(self, new_timestamp: int = 0, **_: object) -> None:
        self._timestamp = new_timestamp

    def get_connector_context_property(self, _identifier: str, key: str) -> str | None:
        return self._context.get(key)

    def set_connector_context_property(self, _identifier: str, key: str, value: str) -> None:
        self._context[key] = value


def _manager(siemplify: _Siemplify, severities: list[int] | None = None) -> SpyCloudManager:
    """Build a manager without running __init__ (which needs connector params)."""
    instance = object.__new__(SpyCloudManager)
    instance.siemplify = siemplify
    instance._context_identifier = "connector-1"
    instance.severities = severities if severities is not None else [20, 25, 30]
    instance.enable_compass = False
    instance._pending_context_writes = []
    return instance


class TestIngestionLagBuffer:
    """The publish-date window must never extend to `now`."""

    def test_first_run_window_ends_behind_now(self) -> None:
        checkpoint_manager = CheckpointManager(_Siemplify(timestamp=0))
        since, until = checkpoint_manager.get_next_since_until()

        now = datetime.now(timezone.utc)
        lag_seconds = (now - _parse(until)).total_seconds()

        assert DEFAULT_INGESTION_LAG_MINUTES * 60 - 5 <= lag_seconds
        assert _parse(since) < _parse(until)

    def test_first_run_still_uses_the_full_lookback(self) -> None:
        checkpoint_manager = CheckpointManager(_Siemplify(timestamp=0))
        since, _ = checkpoint_manager.get_next_since_until()

        span_hours = (datetime.now(timezone.utc) - _parse(since)).total_seconds() / 3600
        assert 23.9 <= span_hours <= 24.1

    def test_records_published_just_before_the_last_cycle_stay_in_range(self) -> None:
        """Regression: a record published 1 minute ago must not fall behind `since`.

        Previously the checkpoint advanced to `now`, so the next window started
        after records that were published but not yet queryable.
        """
        cycle_ran_at = datetime.now(timezone.utc)
        siemplify = _Siemplify(timestamp=0)
        checkpoint_manager = CheckpointManager(siemplify)

        # Cycle 1 checkpoints at its (lagged) window end.
        _, until = checkpoint_manager.get_next_since_until()
        checkpoint_manager.save_checkpoint(checkpoint_manager.iso_to_epoch_ms(until))

        # A record published shortly before that cycle, indexed only afterwards.
        published_at = cycle_ran_at - timedelta(minutes=1)

        since_next, _ = checkpoint_manager.get_next_since_until()
        assert _parse(since_next) <= published_at.replace(microsecond=0)

    def test_window_is_empty_when_a_cycle_runs_inside_the_lag_interval(self) -> None:
        siemplify = _Siemplify(timestamp=0)
        checkpoint_manager = CheckpointManager(siemplify)

        _, until = checkpoint_manager.get_next_since_until()
        checkpoint_manager.save_checkpoint(checkpoint_manager.iso_to_epoch_ms(until))

        since_next, until_next = checkpoint_manager.get_next_since_until()
        assert _parse(since_next) >= _parse(until_next)

    def test_zero_lag_is_honored_for_callers_that_opt_out(self) -> None:
        checkpoint_manager = CheckpointManager(_Siemplify(timestamp=0), ingestion_lag_minutes=0)
        _, until = checkpoint_manager.get_next_since_until()

        lag_seconds = (datetime.now(timezone.utc) - _parse(until)).total_seconds()
        assert lag_seconds < 60


class _FakeSdk:
    def __init__(self, breach_data: Any) -> None:
        self.breach_data = breach_data


class _CountingBreachData:
    """Serves a fixed record batch per chunk request (publish or modification date)."""

    def __init__(self, records_per_chunk: int = 1, error: Exception | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self._records_per_chunk = records_per_chunk
        self._error = error

    def watchlist(self, **kwargs: Any) -> list[dict[str, Any]]:
        self.calls.append(kwargs)
        if self._error:
            raise self._error
        start = kwargs.get("since") or kwargs.get("since_modification")
        return [{"document_id": f"{start}-{i}"} for i in range(self._records_per_chunk)]


class TestWatchlistPerCycleBound:
    """A Watchlist pull must not drain a whole backlog into one package.

    Every packaged alert carries a full UDM event and runs ~10 KB on the wire, so
    a cycle that drained a 24-hour lookback (12 chunks) at once wrote tens of MB
    to stdout in a single return_package and the platform discarded all of it.
    The pull now takes a bounded slice and reports the boundary it reached, which
    is the only point the caller may checkpoint.
    """

    @staticmethod
    def _window(hours: int) -> tuple[str, str]:
        until = datetime.now(timezone.utc).replace(microsecond=0)
        return (until - timedelta(hours=hours)).strftime(ISO), until.strftime(ISO)

    def test_stops_at_the_chunk_cap_and_reports_the_reached_boundary(self) -> None:
        since, until = self._window(hours=24)
        siemplify = _Siemplify()
        instance = _manager(siemplify)
        instance.sdk = _FakeSdk(_CountingBreachData())

        records, reached_until = instance._run_watchlist(since=since, until=until)

        assert len(instance.sdk.breach_data.calls) == manager_module.WATCHLIST_MAX_CHUNKS_PER_CYCLE
        assert len(records) == manager_module.WATCHLIST_MAX_CHUNKS_PER_CYCLE
        # The untouched tail of the window must not be checkpointed over.
        assert reached_until != until
        assert _parse(reached_until) == _parse(since) + timedelta(
            hours=manager_module.MAX_WATCHLIST_WINDOW_HOURS * manager_module.WATCHLIST_MAX_CHUNKS_PER_CYCLE
        )

    def test_fully_drained_window_reports_until_unchanged(self) -> None:
        since, until = self._window(hours=manager_module.MAX_WATCHLIST_WINDOW_HOURS)
        siemplify = _Siemplify()
        instance = _manager(siemplify)
        instance.sdk = _FakeSdk(_CountingBreachData())

        _, reached_until = instance._run_watchlist(since=since, until=until)

        assert reached_until == until

    def test_expired_time_budget_leaves_the_checkpoint_unmoved(self) -> None:
        since, until = self._window(hours=24)
        siemplify = _Siemplify()
        instance = _manager(siemplify)
        instance.sdk = _FakeSdk(_CountingBreachData())

        records, reached_until = instance._run_watchlist(
            since=since,
            until=until,
            deadline_monotonic=time.monotonic() - 1,
        )

        assert instance.sdk.breach_data.calls == []
        assert records == []
        assert reached_until is None


class TestModificationPull:
    """The modification-date pull follows the same checkpoint model as the publish-date pull."""

    @staticmethod
    def _instance(context: dict[str, str] | None = None, **breach_kwargs: Any) -> SpyCloudManager:
        instance = _manager(_Siemplify(context=context))
        instance.sdk = _FakeSdk(_CountingBreachData(**breach_kwargs))
        return instance

    @staticmethod
    def _checkpoint(minutes_ago: int) -> str:
        return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime(ISO)

    def test_resumes_one_second_after_the_saved_checkpoint(self) -> None:
        checkpoint = self._checkpoint(minutes_ago=60)
        instance = self._instance({WATCHLIST_MODIFICATION_CHECKPOINT_KEY: checkpoint})

        instance._run_watchlist_modification(deadline_monotonic=time.monotonic() + 30)

        call = instance.sdk.breach_data.calls[0]
        assert _parse(call["since_modification"]) == _parse(checkpoint) + timedelta(seconds=1)
        assert "since" not in call
        # Same ingestion lag as the publish-date window.
        lag_seconds = (datetime.now(timezone.utc) - _parse(call["until_modification"])).total_seconds()
        assert DEFAULT_INGESTION_LAG_MINUTES * 60 - 5 <= lag_seconds

    def test_records_are_tagged_and_the_checkpoint_waits_for_delivery(self) -> None:
        instance = self._instance({WATCHLIST_MODIFICATION_CHECKPOINT_KEY: self._checkpoint(minutes_ago=60)})

        records = instance._run_watchlist_modification(deadline_monotonic=time.monotonic() + 30)

        assert records[0][COLLECTION_SOURCE_FIELD] == SOURCE_WATCHLIST_MODIFICATION
        until = instance.sdk.breach_data.calls[0]["until_modification"]
        assert dict(instance._pending_context_writes)[WATCHLIST_MODIFICATION_CHECKPOINT_KEY] == until
        # Not persisted until commit_pending() runs after return_package.
        assert instance.siemplify._context[WATCHLIST_MODIFICATION_CHECKPOINT_KEY] != until

    def test_first_run_uses_the_24_hour_lookback(self) -> None:
        instance = self._instance()

        instance._run_watchlist_modification(deadline_monotonic=time.monotonic() + 30)

        since = _parse(instance.sdk.breach_data.calls[0]["since_modification"])
        span_hours = (datetime.now(timezone.utc) - since).total_seconds() / 3600
        assert 23.9 <= span_hours <= 24.1

    def test_window_inside_the_lag_interval_is_skipped(self) -> None:
        instance = self._instance({WATCHLIST_MODIFICATION_CHECKPOINT_KEY: self._checkpoint(minutes_ago=1)})

        records = instance._run_watchlist_modification(deadline_monotonic=time.monotonic() + 30)

        assert records == []
        assert instance.sdk.breach_data.calls == []
        assert instance._pending_context_writes == []

    def test_failure_returns_nothing_and_leaves_the_checkpoint(self) -> None:
        checkpoint = self._checkpoint(minutes_ago=60)
        instance = self._instance(
            {WATCHLIST_MODIFICATION_CHECKPOINT_KEY: checkpoint},
            error=SpyCloudException("boom"),
        )

        records = instance._run_watchlist_modification(deadline_monotonic=time.monotonic() + 30)

        assert records == []
        assert instance._pending_context_writes == []
        assert instance.siemplify._context[WATCHLIST_MODIFICATION_CHECKPOINT_KEY] == checkpoint


class TestModificationDateParams:
    """The API filters on record_modification_date via *_modification_date params."""

    def test_modification_window_uses_the_documented_param_names(self) -> None:
        params = BaseClient(handler=None)._build_date_params(
            since_modification="2026-12-01T00:00:00Z",
            until_modification="2026-12-01T02:00:00Z",
        )

        assert params == {
            "since_modification_date": "2026-12-01T00:00:00Z",
            "until_modification_date": "2026-12-01T02:00:00Z",
        }
