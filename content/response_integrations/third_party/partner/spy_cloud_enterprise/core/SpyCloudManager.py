from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from TIPCommon.extraction import extract_connector_param

from .CheckpointManager import CheckpointManager
from .Constants import ENDPOINT_PING
from .exceptions import SpyCloudInvalidCursorException
from .SpyCloudSDK import SpyCloudSDK

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

SPYCLOUD_API_KEY = "API Key"
ENABLE_COMPASS = "Enable Compass"
SEVERITIES = "SEVERITIES"
VERIFY_SSL = "Verify SSL"
API_ROOT = "API Root"

MAX_WATCHLIST_WINDOW_HOURS = 2
MAX_COMPASS_WINDOW_HOURS = 2
COMPASS_LAST_RUN_DATE_KEY = "compass_last_run_date"

MAX_WATCHLIST_MODIFICATION_WINDOW_HOURS = 2
WATCHLIST_MODIFICATION_LAST_RUN_DATE_KEY = "watchlist_modification_last_run_date"
WATCHLIST_MODIFICATION_CHECKPOINT_KEY = "watchlist_modification_checkpoint"

# Resumable-drain state for the once-daily modification pull. SpyCloud's
# modification endpoint can return hundreds of thousands of records per day
# (guide: "newly cracked passwords"), far more than a SecOps dynamic-script
# connector can fetch + convert + package within its hard ~59s timeout. We keep
# the guide's semantics (once per calendar day, 2-hour windows, cursor
# pagination) but drain a bounded slice per connector cycle and persist progress
# so the next cycle resumes instead of restarting or timing out.
WATCHLIST_MODIFICATION_WINDOW_UNTIL_KEY = "watchlist_modification_window_until"
WATCHLIST_MODIFICATION_CURSOR_SINCE_KEY = "watchlist_modification_cursor_since"
WATCHLIST_MODIFICATION_CURSOR_KEY = "watchlist_modification_cursor"

# Consecutive-failure counter for the resumable drain. A drain that is resumed
# from persisted state can fail identically on every cycle (an expired cursor, a
# window the API keeps rejecting), and because a failed cycle persists no
# progress the connector would retry the same doomed request forever. After this
# many consecutive failures the in-progress window is abandoned so the drain can
# re-plan from the modification checkpoint instead of staying wedged.
WATCHLIST_MODIFICATION_FAILURE_COUNT_KEY = "watchlist_modification_failure_count"
MODIFICATION_MAX_CONSECUTIVE_FAILURES = 3

# An expired cursor is recovered by restarting the current 2-hour chunk without
# it. Bound the retries per cycle so a chunk that keeps handing back cursors the
# API then rejects cannot spin inside a single connector cycle.
MODIFICATION_MAX_CURSOR_RESETS_PER_CYCLE = 2

# Per-cycle bounds. The record cap normally binds first and keeps the volume
# handed to UDM conversion + return_package small enough to finish well inside
# the connector timeout. The time budget is a wall-clock backstop covering all
# fetching (publish-date pull + modification drain) so that the remaining time
# in the ~59s SecOps cycle is reserved for catalog enrichment, UDM conversion,
# and return_package.
#
# The record cap is also a *payload* bound, not just a time bound. Each packaged
# alert carries a full UDM event (a serialized JSON blob plus ~110 flattened
# spycloud_* fields) and runs about 10 KB on the wire, so a cycle that delivered
# ~2,000 alerts wrote ~20 MB to stdout in a single return_package -- far beyond
# what the platform will parse back, and every alert in the cycle was dropped.
# Keep the combined per-cycle total in the low hundreds.
MODIFICATION_MAX_RECORDS_PER_CYCLE = 400
MODIFICATION_TIME_BUDGET_SECONDS = 25

# Per-cycle bound on the publish-date pull, for the same payload reason.
# `_build_time_chunks` can yield a dozen 2-hour chunks (the initial 24-hour
# lookback, or any cycle resuming after downtime) and the pull used to drain all
# of them at once while advancing the checkpoint straight to `until`. Instead,
# take a bounded slice and only advance the checkpoint to the chunk boundary
# actually reached, so the remaining chunks are picked up by later cycles.
WATCHLIST_MAX_CHUNKS_PER_CYCLE = 1
WATCHLIST_MAX_RECORDS_PER_CYCLE = 400

# Breach catalog enrichment (integration guide 9.1.2 Option A: cache the catalog
# locally and join on source_id). We never download the full global catalog;
# instead we lazily fetch the catalog entry for each source_id we encounter and
# cache it in connector context, bounded per cycle so enrichment stays inside
# the connector timeout. Enrichment is best-effort: a record whose source is not
# yet cached is still ingested, just without breach title/category until a later
# cycle warms the cache.
BREACH_CATALOG_CACHE_KEY = "breach_catalog_cache"
BREACH_CATALOG_MAX_FETCH_PER_CYCLE = 15
BREACH_CATALOG_FETCH_BUDGET_SECONDS = 8
# Cap the persisted cache so the connector-context value stays bounded. A single
# Watchlist references a limited set of breach sources, so this is generous;
# oldest-inserted entries are dropped first if exceeded.
BREACH_CATALOG_MAX_ENTRIES = 5000
# Minimal fields kept per source (guide 9.1.2: breach title + breach_main_category),
# plus a few others the UDM converter surfaces from the catalog entry.
BREACH_CATALOG_CACHE_FIELDS = (
    "id",
    "source_id",
    "title",
    "short_title",
    "breach_main_category",
    "breach_category",
    "confidence",
    "site",
    "description",
    "tlp",
    "service",
    "published_date",
    "breach_date",
)

SOURCE_WATCHLIST_MODIFICATION = "watchlist_modification"

COLLECTION_SOURCE_FIELD = "spycloud_collection_source"
SOURCE_WATCHLIST = "watchlist"
SOURCE_COMPASS = "compass"

WATCHLIST_ENDPOINT = "/enterprise-v2/breach/data/watchlist"
COMPASS_ENDPOINT = "/enterprise-v2/compass/data"

SAFE_SAMPLE_FIELDS = [
    COLLECTION_SOURCE_FIELD,
    "document_id",
    "source_id",
    "severity",
    "log_id",
    "infected_machine_id",
    "target_domain",
    "target_subdomain",
    "spycloud_publish_date",
    "infected_time",
    "record_modification_date",
    "record_cracked_date",
    "record_addition_date",
    "malware_family",
]

SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "cookie",
    "token",
    "secret",
    "credential",
    "private_key",
    "cc_",
    "bank_",
    "taxid",
    "ssn",
    "national_id",
)


class SpyCloudManager:
    def __init__(self, siemplify: Any) -> None:
        self.siemplify = siemplify
        self.checkpoint_manager = CheckpointManager(self.siemplify)

        # Connector runs use a SiemplifyConnectorExecution object, which does
        # not expose get/set_script_property (those live on SiemplifyAction).
        # Persist per-connector state through the connector context property
        # API instead, keyed by the connector identifier.
        try:
            self._context_identifier = self.siemplify.context.connector_info.identifier
        except AttributeError:
            self._context_identifier = self.siemplify.script_name

        api_key = extract_connector_param(
            self.siemplify,
            param_name=SPYCLOUD_API_KEY,
            is_mandatory=True,
            print_value=False,
        )

        api_root = extract_connector_param(
            self.siemplify,
            param_name=API_ROOT,
            is_mandatory=True,
            input_type=str,
            print_value=True,
        )

        enable_compass = extract_connector_param(
            self.siemplify,
            param_name=ENABLE_COMPASS,
            is_mandatory=False,
            input_type=bool,
            default_value=False,
            print_value=True,
        )

        severities = extract_connector_param(
            self.siemplify,
            param_name=SEVERITIES,
            is_mandatory=False,
            print_value=True,
        )

        verify_ssl = extract_connector_param(
            self.siemplify,
            param_name=VERIFY_SSL,
            is_mandatory=False,
            default_value=True,
            input_type=bool,
            print_value=True,
        )

        self.api_root = api_root
        self.enable_compass = bool(enable_compass)
        self.verify_ssl = verify_ssl

        self.severities = []
        if severities:
            for raw_severity in str(severities).split(","):
                cleaned = raw_severity.strip()
                if not cleaned:
                    continue
                try:
                    self.severities.append(int(cleaned))
                except ValueError:
                    self.siemplify.LOGGER.warn(
                        f"Invalid severity value '{cleaned}' ignored. Please ensure only integers are configured."
                    )

        self.siemplify.LOGGER.info(
            "SpyCloud manager configuration parsed. "
            f"enable_compass={self.enable_compass}, severities={self.severities}, "
            f"verify_ssl={self.verify_ssl}"
        )

        self.sdk = SpyCloudSDK(
            api_key,
            base_url=self.api_root,
            verify_ssl=self.verify_ssl,
        )

        # Progress (modification-drain cursor/window, Compass daily gate) is
        # queued here during a cycle and only persisted via commit_pending()
        # after return_package succeeds, so a mid-cycle failure re-delivers
        # rather than skips records (integration guide 9.2).
        self._pending_context_writes: list[tuple[str, str]] = []
        self._modification_drain_in_progress = False

    def _parse_iso_z(self, value: str) -> datetime:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)

    def _format_iso_z(self, value: datetime) -> str:
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _format_compass_date_param(self, value: str) -> str:
        """Reduce a window bound to the date-only format the Compass endpoint accepts.

        The Compass data endpoint currently accepts date-only since/until values
        in YYYY-MM-DD format. Watchlist continues to use full ISO timestamps.
        """
        if value in (None, ""):
            return value

        try:
            return self._parse_iso_z(value).date().isoformat()
        except Exception:
            # Fall back to the leading date portion. This keeps the request
            # date-only even if a future caller provides a slightly different
            # timestamp format.
            return str(value).strip()[:10]

    def _build_time_chunks(self, since: str, until: str, max_hours: int) -> list[tuple[str, str]]:
        start = self._parse_iso_z(since)
        end = self._parse_iso_z(until)

        chunks = []
        current = start

        while current < end:
            chunk_end = min(current + timedelta(hours=max_hours), end)
            chunks.append((self._format_iso_z(current), self._format_iso_z(chunk_end)))
            current = chunk_end

        return chunks

    def _get_context_property(self, key: str) -> str | None:
        return self.siemplify.get_connector_context_property(self._context_identifier, key)

    def _set_context_property(self, key: str, value: str) -> None:
        self.siemplify.set_connector_context_property(self._context_identifier, key, value)

    def _defer_context_property(self, key: str, value: str) -> None:
        """Queue a connector-context write to be committed only after this cycle's
        records have been successfully delivered (see commit_pending). Keeps
        modification-drain / Compass progress from advancing ahead of delivery.
        """
        self._pending_context_writes = [(k, v) for (k, v) in self._pending_context_writes if k != key]
        self._pending_context_writes.append((key, value))

    def commit_pending(self) -> None:
        """Persist deferred progress. Call only after return_package succeeds."""
        for key, value in self._pending_context_writes:
            self._set_context_property(key, value)
        self._pending_context_writes = []

    def _load_compass_last_run_date(self) -> str | None:
        return self._get_context_property(COMPASS_LAST_RUN_DATE_KEY)

    def _save_compass_last_run_date(self, value: str) -> None:
        self._set_context_property(COMPASS_LAST_RUN_DATE_KEY, value)

    def _should_run_compass_today(self) -> bool:
        today = datetime.now(timezone.utc).date().isoformat()
        last_run_date = self._load_compass_last_run_date()

        self.siemplify.LOGGER.info(f"Compass daily gate check. last_run_date={last_run_date}, today={today}")

        return last_run_date != today

    def _load_watchlist_modification_last_run_date(self) -> str | None:
        return self._get_context_property(WATCHLIST_MODIFICATION_LAST_RUN_DATE_KEY)

    def _save_watchlist_modification_last_run_date(self, value: str) -> None:
        self._set_context_property(WATCHLIST_MODIFICATION_LAST_RUN_DATE_KEY, value)

    def _should_run_watchlist_modification_today(self) -> bool:
        today = datetime.now(timezone.utc).date().isoformat()
        last_run_date = self._load_watchlist_modification_last_run_date()

        self.siemplify.LOGGER.info(
            f"Watchlist modification daily gate check. last_run_date={last_run_date}, today={today}"
        )

        return last_run_date != today

    def _load_watchlist_modification_checkpoint(self) -> str | None:
        return self._get_context_property(WATCHLIST_MODIFICATION_CHECKPOINT_KEY)

    def _save_watchlist_modification_checkpoint(self, value: str) -> None:
        self._set_context_property(WATCHLIST_MODIFICATION_CHECKPOINT_KEY, value)

    def _get_watchlist_modification_time_window(self) -> tuple[str, str]:
        """Derive the window for the once-daily modified-record ingestion.

        Initial run uses the same 24-hour lookback behavior as the normal connector.
        Subsequent runs continue from the saved modification checkpoint.
        """
        checkpoint_value = self._load_watchlist_modification_checkpoint()
        now = datetime.now(timezone.utc)
        until = self._format_iso_z(now)

        if not checkpoint_value:
            since = self._format_iso_z(now - timedelta(hours=24))
            return since, until

        try:
            since_dt = self._parse_iso_z(checkpoint_value) + timedelta(seconds=1)
            since = self._format_iso_z(since_dt)
            return since, until
        except Exception:
            self.siemplify.LOGGER.error(
                "Invalid Watchlist modification checkpoint found. Falling back to a 24-hour modification lookback."
            )
            since = self._format_iso_z(now - timedelta(hours=24))
            return since, until

    def _is_sensitive_key(self, key: object) -> bool:
        key_lower = str(key).lower()
        return any(fragment in key_lower for fragment in SENSITIVE_KEY_FRAGMENTS)

    def _safe_record_preview(self, record: object) -> SingleJson:
        if not isinstance(record, dict):
            return {"type": type(record).__name__}

        preview = {
            key: record.get(key) for key in SAFE_SAMPLE_FIELDS if key in record and not self._is_sensitive_key(key)
        }
        preview["non_sensitive_keys"] = sorted(str(key) for key in record.keys() if not self._is_sensitive_key(key))[
            :50
        ]
        return preview

    def _log_safe_samples(
        self,
        label: str,
        records: list[Any] | None,
        is_test_run: bool,
        limit: int = 3,
    ) -> None:
        if not is_test_run:
            return

        records = records or []
        for index, record in enumerate(records[:limit], start=1):
            try:
                preview = json.dumps(self._safe_record_preview(record), sort_keys=True, default=str)
            except Exception:
                preview = str(self._safe_record_preview(record))

            self.siemplify.LOGGER.info(f"{label} safe sample #{index}: {preview}")

    def _tag_records(self, records: list[Any] | None, source: str) -> list[Any]:
        tagged_records = []
        for record in records or []:
            if isinstance(record, dict):
                tagged_record = dict(record)
                tagged_record[COLLECTION_SOURCE_FIELD] = source
                tagged_records.append(tagged_record)
            else:
                tagged_records.append(record)
        return tagged_records

    def get_time_window(self) -> tuple[str, str]:
        """Get the next publish-date window from the checkpoint manager.

        Returns:
            The ``(since, until)`` window as ISO-8601 UTC strings.
        """
        return self.checkpoint_manager.get_next_since_until()

    def _run_watchlist(
        self,
        since: str,
        until: str,
        deadline_monotonic: float | None = None,
        is_test_run: bool = False,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Pull Watchlist records by publish date, bounded to a slice of the window per cycle.

        Returns ``(records, reached_until)``. ``reached_until`` is the end of the
        last chunk actually fetched, which is what the caller may checkpoint --
        it equals ``until`` only when the whole window was drained this cycle.
        ``None`` means nothing was fetched and the checkpoint must not move.
        """
        response: list[dict[str, Any]] = []

        watchlist_chunks = self._build_time_chunks(since=since, until=until, max_hours=MAX_WATCHLIST_WINDOW_HOURS)

        self.siemplify.LOGGER.info(
            "Watchlist collection plan. "
            f"endpoint={WATCHLIST_ENDPOINT}, chunks={len(watchlist_chunks)}, "
            f"chunks_this_cycle<={WATCHLIST_MAX_CHUNKS_PER_CYCLE}, "
            f"window={since} -> {until}, severities={self.severities}"
        )

        reached_until: str | None = None

        for index, (chunk_since, chunk_until) in enumerate(watchlist_chunks, start=1):
            if index > WATCHLIST_MAX_CHUNKS_PER_CYCLE:
                self.siemplify.LOGGER.info(
                    "Watchlist pull paused: per-cycle chunk cap "
                    f"({WATCHLIST_MAX_CHUNKS_PER_CYCLE}) reached at {reached_until}; "
                    "remaining chunks resume next cycle."
                )
                break
            if len(response) >= WATCHLIST_MAX_RECORDS_PER_CYCLE:
                self.siemplify.LOGGER.info(
                    "Watchlist pull paused: per-cycle record cap "
                    f"({WATCHLIST_MAX_RECORDS_PER_CYCLE}) reached at {reached_until}; "
                    "remaining chunks resume next cycle."
                )
                break
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                self.siemplify.LOGGER.info(
                    f"Watchlist pull paused: time budget reached at {reached_until}; "
                    "remaining chunks resume next cycle."
                )
                break

            self.siemplify.LOGGER.info(
                "Fetching Watchlist chunk from "
                f"{WATCHLIST_ENDPOINT}: chunk={index}/{len(watchlist_chunks)}, "
                f"since={chunk_since}, until={chunk_until}, severities={self.severities}"
            )

            chunk_response = (
                self.sdk.breach_data.watchlist(since=chunk_since, until=chunk_until, severities=self.severities) or []
            )
            tagged_chunk_response = self._tag_records(chunk_response, SOURCE_WATCHLIST)
            response.extend(tagged_chunk_response)
            # Only advance past a chunk that was fully fetched, so a later pause
            # can never checkpoint over records this cycle did not deliver.
            reached_until = chunk_until

            self.siemplify.LOGGER.info(
                f"Watchlist chunk {index}/{len(watchlist_chunks)} returned {len(tagged_chunk_response)} record(s)"
            )
            self._log_safe_samples(
                label=f"Watchlist chunk {index}/{len(watchlist_chunks)}",
                records=tagged_chunk_response,
                is_test_run=is_test_run,
                limit=1,
            )

        self.siemplify.LOGGER.info(
            f"Watchlist total returned {len(response)} record(s); reached_until={reached_until} (window until={until})"
        )
        return response, reached_until

    def _complete_watchlist_modification_window(self, window_until: str) -> None:
        """Mark the current daily modification window fully drained (deferred)."""
        today = datetime.now(timezone.utc).date().isoformat()
        self._defer_context_property(WATCHLIST_MODIFICATION_LAST_RUN_DATE_KEY, today)
        self._defer_context_property(WATCHLIST_MODIFICATION_CHECKPOINT_KEY, window_until)
        self._defer_context_property(WATCHLIST_MODIFICATION_WINDOW_UNTIL_KEY, "")
        self._defer_context_property(WATCHLIST_MODIFICATION_CURSOR_SINCE_KEY, "")
        self._defer_context_property(WATCHLIST_MODIFICATION_CURSOR_KEY, "")
        self.siemplify.LOGGER.info(
            "Watchlist modification daily pull completed. "
            f"Will save (on delivery) last_run_date={today}, checkpoint={window_until}"
        )

    def _clear_watchlist_modification_failures(self) -> None:
        """Reset the consecutive-failure counter after a drain cycle succeeds."""
        if self._get_context_property(WATCHLIST_MODIFICATION_FAILURE_COUNT_KEY):
            self._set_context_property(WATCHLIST_MODIFICATION_FAILURE_COUNT_KEY, "0")

    def _abandon_watchlist_modification_window(self, reason: str) -> None:
        """Drop a wedged in-progress modification window.

        Written immediately rather than deferred: this is failure recovery, not
        delivery progress, and it must persist even on a cycle that delivers no
        records. Nothing is lost by clearing it -- the modification checkpoint
        only advances when a window completes, so the abandoned range is covered
        again by the next window. The daily gate is marked as run so a
        persistently failing window backs off for the rest of the day instead of
        restarting on the very next cycle.
        """
        today = datetime.now(timezone.utc).date().isoformat()
        self._set_context_property(WATCHLIST_MODIFICATION_WINDOW_UNTIL_KEY, "")
        self._set_context_property(WATCHLIST_MODIFICATION_CURSOR_SINCE_KEY, "")
        self._set_context_property(WATCHLIST_MODIFICATION_CURSOR_KEY, "")
        self._set_context_property(WATCHLIST_MODIFICATION_LAST_RUN_DATE_KEY, today)
        self._set_context_property(WATCHLIST_MODIFICATION_FAILURE_COUNT_KEY, "0")
        self.siemplify.LOGGER.warn(
            "Abandoning the in-progress Watchlist modification window after "
            f"{MODIFICATION_MAX_CONSECUTIVE_FAILURES} consecutive failures: {reason}. "
            "Drain state cleared and backed off until tomorrow; the range will be "
            "re-planned from the modification checkpoint, so no records are dropped."
        )

    def _record_watchlist_modification_failure(self, error: Exception) -> None:
        """Count a failed drain cycle and abandon the window once it is clearly stuck.

        A failing cycle persists no progress, so without this the connector would
        replay the identical failing request on every cycle indefinitely.
        """
        try:
            failures = int(self._get_context_property(WATCHLIST_MODIFICATION_FAILURE_COUNT_KEY) or 0)
        except (TypeError, ValueError):
            failures = 0
        failures += 1

        window_until = self._get_context_property(WATCHLIST_MODIFICATION_WINDOW_UNTIL_KEY)
        if window_until and failures >= MODIFICATION_MAX_CONSECUTIVE_FAILURES:
            self._abandon_watchlist_modification_window(reason=str(error))
            return

        self._set_context_property(WATCHLIST_MODIFICATION_FAILURE_COUNT_KEY, str(failures))
        self.siemplify.LOGGER.info(
            "Watchlist modification drain failure recorded. "
            f"consecutive_failures={failures}/{MODIFICATION_MAX_CONSECUTIVE_FAILURES}"
        )

    def _drain_watchlist_modification(
        self,
        deadline_monotonic: float,
        is_test_run: bool = False,
    ) -> list[dict[str, Any]]:
        """Run a cursor-resumable, time-budgeted slice of the once-daily modification pull.

        Follows the integration guide (once per calendar day, 2-hour windows,
        cursor pagination) but only fetches a bounded slice per connector cycle
        so the connector always returns before the ~59s SecOps timeout. Progress
        (window, current chunk, cursor) is persisted to connector context after
        every page, so the next cycle resumes exactly where this one stopped.

        Returns the records fetched this cycle.

        Progress (window, current chunk, cursor) is tracked in local variables
        during the cycle and only *deferred* for persistence (committed after
        return_package succeeds), so a mid-cycle timeout re-delivers the same
        slice on the next cycle instead of advancing past undelivered records.
        """
        self._modification_drain_in_progress = False
        window_until = self._get_context_property(WATCHLIST_MODIFICATION_WINDOW_UNTIL_KEY)

        if not window_until:
            # No drain in progress. Guardrail: start at most once per calendar day.
            if not self._should_run_watchlist_modification_today():
                self.siemplify.LOGGER.info("Skipping Watchlist modification pull because it already ran today.")
                return []
            window_since, window_until = self._get_watchlist_modification_time_window()
            cursor_since = window_since
            cursor = ""
            self.siemplify.LOGGER.info(
                "Watchlist modification daily pull starting. "
                f"window={window_since} -> {window_until}, "
                f"severities={self.severities}"
            )
        else:
            cursor_since = self._get_context_property(WATCHLIST_MODIFICATION_CURSOR_SINCE_KEY) or ""
            cursor = self._get_context_property(WATCHLIST_MODIFICATION_CURSOR_KEY) or ""
            self.siemplify.LOGGER.info(
                "Resuming in-progress Watchlist modification drain. "
                f"window_until={window_until}, cursor_since={cursor_since}"
            )

        records = []
        fetched = 0
        completed = False
        cursor_resets = 0

        while True:
            if fetched >= MODIFICATION_MAX_RECORDS_PER_CYCLE:
                self.siemplify.LOGGER.info(
                    f"Watchlist modification drain paused: per-cycle cap "
                    f"({MODIFICATION_MAX_RECORDS_PER_CYCLE}) reached; will resume next cycle."
                )
                break
            if time.monotonic() >= deadline_monotonic:
                self.siemplify.LOGGER.info(
                    "Watchlist modification drain paused: time budget reached; will resume next cycle."
                )
                break

            if not cursor_since or self._parse_iso_z(cursor_since) >= self._parse_iso_z(window_until):
                completed = True
                break

            chunk_until_dt = min(
                self._parse_iso_z(cursor_since) + timedelta(hours=MAX_WATCHLIST_MODIFICATION_WINDOW_HOURS),
                self._parse_iso_z(window_until),
            )
            chunk_until = self._format_iso_z(chunk_until_dt)
            start_cursor = cursor or None
            remaining_cap = MODIFICATION_MAX_RECORDS_PER_CYCLE - fetched

            self.siemplify.LOGGER.info(
                "Fetching Watchlist modification page from "
                f"{WATCHLIST_ENDPOINT}: since_modification={cursor_since}, "
                f"until_modification={chunk_until}, severities={self.severities}, "
                f"resume_cursor={'yes' if start_cursor else 'no'}, max_records={remaining_cap}"
            )

            try:
                page, next_cursor = self.sdk.breach_data.watchlist_page(
                    since_modification=cursor_since,
                    until_modification=chunk_until,
                    severities=self.severities,
                    start_cursor=start_cursor,
                    max_records=remaining_cap,
                )
            except SpyCloudInvalidCursorException as e:
                if not start_cursor:
                    # No cursor was sent, so this is not a resumable failure.
                    raise

                cursor_resets += 1
                if cursor_resets > MODIFICATION_MAX_CURSOR_RESETS_PER_CYCLE:
                    self.siemplify.LOGGER.error(
                        "Watchlist modification drain giving up this cycle after "
                        f"{cursor_resets} cursor resets; will resume next cycle. Error: {e}"
                    )
                    cursor = ""
                    break

                # SpyCloud cursors expire, and this one was persisted across
                # connector cycles. Restart this 2-hour chunk from its start
                # instead of re-sending a dead cursor forever. Records already
                # delivered from the chunk are re-fetched and deduplicated
                # downstream by alert identifier, which is strictly better than a
                # permanently wedged drain.
                self.siemplify.LOGGER.warn(
                    "SpyCloud rejected the resumed Watchlist modification cursor "
                    f"(expired). Restarting chunk since_modification={cursor_since} "
                    f"without a cursor. Error: {e}"
                )
                cursor = ""
                continue

            page = page or []
            tagged_page = self._tag_records(page, SOURCE_WATCHLIST_MODIFICATION)
            records.extend(tagged_page)
            fetched += len(tagged_page)

            if next_cursor:
                # More pages remain within this 2-hour chunk; resume from cursor.
                cursor = next_cursor
                self.siemplify.LOGGER.info(
                    f"Watchlist modification chunk partial: {len(tagged_page)} record(s) "
                    "this page; more pages remain in chunk."
                )
            else:
                # Chunk fully drained; advance to the next 2-hour chunk.
                cursor_since = chunk_until
                cursor = ""
                self.siemplify.LOGGER.info(
                    f"Watchlist modification chunk complete: {len(tagged_page)} record(s); advanced to {chunk_until}."
                )

        # Defer progress persistence until the records are actually delivered.
        if completed:
            self._complete_watchlist_modification_window(window_until)
        else:
            self._modification_drain_in_progress = True
            self._defer_context_property(WATCHLIST_MODIFICATION_WINDOW_UNTIL_KEY, window_until)
            self._defer_context_property(WATCHLIST_MODIFICATION_CURSOR_SINCE_KEY, cursor_since)
            self._defer_context_property(WATCHLIST_MODIFICATION_CURSOR_KEY, cursor)

        self._log_safe_samples(
            label="Watchlist modification",
            records=records,
            is_test_run=is_test_run,
            limit=1,
        )
        self.siemplify.LOGGER.info(f"Watchlist modification returned {len(records)} record(s) this cycle.")
        return records

    def _run_compass(
        self,
        since: str,
        until: str,
        is_test_run: bool = False,
    ) -> list[dict[str, Any]]:
        response = []

        compass_since = self._format_compass_date_param(since)
        compass_until = self._format_compass_date_param(until)

        self.siemplify.LOGGER.info(
            "Compass collection plan. "
            f"endpoint={COMPASS_ENDPOINT}, requests=1, "
            f"source_window={since} -> {until}, "
            f"api_date_window={compass_since} -> {compass_until}"
        )
        self.siemplify.LOGGER.info(
            "Compass API requires date-only parameters. "
            f"Converted since/until for Compass only: "
            f"since={compass_since}, until={compass_until}"
        )
        self.siemplify.LOGGER.info(
            f"Fetching Compass data from {COMPASS_ENDPOINT}: since={compass_since}, until={compass_until}"
        )

        chunk_response = self.sdk.compass.data(since=compass_since, until=compass_until) or []
        tagged_chunk_response = self._tag_records(chunk_response, SOURCE_COMPASS)
        response.extend(tagged_chunk_response)

        self.siemplify.LOGGER.info(f"Compass request returned {len(tagged_chunk_response)} record(s)")
        self._log_safe_samples(
            label="Compass request",
            records=tagged_chunk_response,
            is_test_run=is_test_run,
            limit=1,
        )

        self.siemplify.LOGGER.info(f"Compass total returned {len(response)} record(s)")
        return response

    def _load_breach_catalog_cache(self) -> SingleJson:
        raw = self._get_context_property(BREACH_CATALOG_CACHE_KEY)
        if not raw:
            return {}
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except Exception:
            self.siemplify.LOGGER.warn("Breach catalog cache was unreadable; starting a fresh cache.")
            return {}

    def _save_breach_catalog_cache(self, cache: SingleJson) -> None:
        try:
            self._set_context_property(BREACH_CATALOG_CACHE_KEY, json.dumps(cache, default=str))
        except Exception as e:
            self.siemplify.LOGGER.error(f"Failed to persist breach catalog cache: {e}")

    @staticmethod
    def _minimal_catalog_entry(entry: Any) -> SingleJson:
        if not isinstance(entry, dict):
            return {}
        return {key: entry.get(key) for key in BREACH_CATALOG_CACHE_FIELDS if entry.get(key) not in (None, "", [], {})}

    def _distinct_source_ids(self, records: list[Any] | None) -> list[str]:
        seen = []
        seen_set = set()
        for record in records or []:
            if not isinstance(record, dict):
                continue
            source_id = record.get("source_id")
            if source_id in (None, ""):
                continue
            key = str(source_id)
            if key not in seen_set:
                seen_set.add(key)
                seen.append(key)
        return seen

    def get_breach_catalog_index(self, records: list[Any] | None) -> SingleJson:
        """Build a source_id -> catalog-metadata index for enriching this cycle's records.

        Follows integration guide 9.1.2 Option A (cache the breach catalog locally
        and join on source_id).

        This never downloads the full global breach catalog (which is far larger
        than any single Watchlist). It lazily fetches only the catalog entries
        for source_ids present in this batch that are not yet cached, bounded per
        cycle so the connector stays within the SecOps ~59s timeout. The cache is
        persisted to connector context and warms over successive cycles.
        Enrichment is best-effort: a record whose source is not yet cached is
        still ingested this cycle, just without breach title/category.

        Args:
            records: Records from this cycle whose source_ids should be enriched.

        Returns:
            A mapping of source_id to cached catalog metadata for the batch's cached sources.
        """
        cache = self._load_breach_catalog_cache()
        source_ids = self._distinct_source_ids(records)
        missing = [sid for sid in source_ids if sid not in cache]

        fetched = 0
        deadline = time.monotonic() + BREACH_CATALOG_FETCH_BUDGET_SECONDS
        for source_id in missing:
            if fetched >= BREACH_CATALOG_MAX_FETCH_PER_CYCLE:
                self.siemplify.LOGGER.info(
                    f"Breach catalog enrichment: per-cycle fetch cap "
                    f"({BREACH_CATALOG_MAX_FETCH_PER_CYCLE}) reached; "
                    f"{len(missing) - fetched} source(s) will enrich on a later cycle."
                )
                break
            if time.monotonic() >= deadline:
                self.siemplify.LOGGER.info(
                    "Breach catalog enrichment: fetch time budget reached; "
                    "remaining sources will enrich on a later cycle."
                )
                break
            try:
                entry = self.sdk.breach_catalog.catalog_by_id(source_id)
            except Exception as e:
                self.siemplify.LOGGER.error(
                    f"Failed to fetch breach catalog entry for source_id={source_id}. "
                    f"Continuing without enrichment for it: {e}"
                )
                continue
            if entry:
                cache[source_id] = self._minimal_catalog_entry(entry)
                fetched += 1

        # Bound the persisted cache size (drop oldest-inserted entries first).
        if len(cache) > BREACH_CATALOG_MAX_ENTRIES:
            overflow = len(cache) - BREACH_CATALOG_MAX_ENTRIES
            for stale_key in list(cache.keys())[:overflow]:
                cache.pop(stale_key, None)

        # The catalog cache is additive and idempotent; committing it immediately
        # (rather than deferring) just avoids re-fetching on a later cycle and is
        # safe even if this cycle's delivery ultimately fails.
        if fetched:
            self._save_breach_catalog_cache(cache)

        index = {sid: cache[sid] for sid in source_ids if sid in cache}
        self.siemplify.LOGGER.info(
            f"Breach catalog enrichment: {len(source_ids)} distinct source(s) in batch, "
            f"{fetched} newly fetched, {len(index)} enriched from cache "
            f"(cache size {len(cache)})."
        )
        return index

    def test_connectivity(self) -> bool:
        """Ping SpyCloud to verify credentials and reachability, and nothing else.

        This intentionally avoids Watchlist and Compass collection so published
        Content Hub test runs cannot bypass production since/until windows,
        Compass daily gating, or connector checkpoints.

        Returns:
            True when the ping succeeds.
        """
        self.siemplify.LOGGER.info(
            f"Test run connectivity check. Pinging SpyCloud breach catalog endpoint: {ENDPOINT_PING}"
        )
        self.sdk.breach_catalog.ping()
        self.siemplify.LOGGER.info(
            "Successfully connected to SpyCloud breach catalog. "
            "No Watchlist data, Compass data, breach records, alerts, or checkpoints "
            "are processed during connector test runs."
        )
        return True

    def _maybe_run_compass(self, since: str, until: str) -> list[dict[str, Any]]:
        """Run the once-daily Compass pull if it has not already run today."""
        try:
            if self._should_run_compass_today():
                compass_response = self._run_compass(
                    since=since,
                    until=until,
                    is_test_run=False,
                )
                today = datetime.now(timezone.utc).date().isoformat()
                self._defer_context_property(COMPASS_LAST_RUN_DATE_KEY, today)
                self.siemplify.LOGGER.info(f"Compass run completed. Will save (on delivery) last_run_date={today}")
                return compass_response
            self.siemplify.LOGGER.info("Skipping Compass because it already ran today.")
        except Exception as e:
            self.siemplify.LOGGER.error(f"Failed to fetch Compass data. Treating as unavailable: {e}")
        return []

    def main(self, is_test_run: bool = False) -> tuple[list[dict[str, Any]], str | None]:
        """Collect Watchlist, modification, and Compass records for one connector cycle.

        Args:
            is_test_run: Whether to run only the connectivity check and skip collection.

        Returns:
            A ``(records, checkpoint_until)`` tuple. ``checkpoint_until`` is the end of the
            Watchlist window actually fetched, or None when the checkpoint must not move.
        """
        if is_test_run:
            self.siemplify.LOGGER.info(
                "Test mode enabled. Running connectivity check only; skipping "
                "Watchlist collection, Watchlist fallback backfill, Compass collection, "
                "and checkpoint updates."
            )
            self.test_connectivity()
            return [], None

        # Wall-clock backstop so heavy once-daily pulls can never push the
        # connector past the SecOps hard timeout.
        fetch_deadline = time.monotonic() + MODIFICATION_TIME_BUDGET_SECONDS

        since, until = self.get_time_window()

        self.siemplify.LOGGER.info(f"since: {since}")
        self.siemplify.LOGGER.info(f"until: {until}")
        self.siemplify.LOGGER.info(f"severities: {self.severities}")
        self.siemplify.LOGGER.info(f"Compass enabled: {self.enable_compass}; is_test_run={is_test_run}")

        response = []
        checkpoint_until = None

        # The window trails `now` by the ingestion-lag buffer, so a cycle running
        # sooner than that after the previous one has nothing mature to fetch yet.
        # Skip the pull and leave the checkpoint alone rather than querying (and
        # checkpointing past) a range SpyCloud has not finished indexing.
        if self._parse_iso_z(since) >= self._parse_iso_z(until):
            self.siemplify.LOGGER.info(
                f"Publish-date window is not open yet (since={since} >= until={until}); "
                "skipping the Watchlist pull this cycle and leaving the checkpoint "
                "unchanged. The modification drain still runs."
            )
        else:
            watchlist_response, reached_until = self._run_watchlist(
                since=since,
                until=until,
                deadline_monotonic=fetch_deadline,
                is_test_run=False,
            )
            # Checkpoint only as far as this cycle actually fetched. When the
            # pull paused early, the untouched tail of the window is re-planned
            # by the next cycle instead of being skipped.
            checkpoint_until = reached_until
            response.extend(watchlist_response)

        modification_in_progress = False
        try:
            modification_response = self._drain_watchlist_modification(
                deadline_monotonic=fetch_deadline,
                is_test_run=False,
            )
            response.extend(modification_response)
            # A drain is still in progress if this cycle paused mid-window.
            # (Read the in-cycle flag, not context: progress is now deferred and
            # not yet persisted at this point.)
            modification_in_progress = self._modification_drain_in_progress
            self._clear_watchlist_modification_failures()
        except Exception as e:
            self.siemplify.LOGGER.error(
                f"Failed to fetch Watchlist modification data. Continuing with normal Watchlist/Compass data: {e}"
            )
            self._record_watchlist_modification_failure(e)

        # Defer Compass while a modification drain is mid-flight or the cycle's
        # time budget is spent, so the two heavy once-daily pulls don't compete
        # for the same connector cycle. Compass stays gated to once per day.
        if self.enable_compass:
            if modification_in_progress or time.monotonic() >= fetch_deadline:
                self.siemplify.LOGGER.info(
                    "Deferring Compass this cycle (modification drain in progress or "
                    "time budget spent); will attempt on a later cycle."
                )
            else:
                response.extend(self._maybe_run_compass(since, until))
        else:
            self.siemplify.LOGGER.info("Compass collection is disabled by connector configuration.")

        self._log_safe_samples(
            label="Combined SpyCloud raw records",
            records=response,
            is_test_run=is_test_run,
            limit=3,
        )

        self.siemplify.LOGGER.info(f"SpyCloud manager returning {len(response)} record(s)")
        return response, checkpoint_until
