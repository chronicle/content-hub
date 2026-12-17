from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from TIPCommon.extraction import extract_connector_param

from .CheckpointManager import DEFAULT_INGESTION_LAG_MINUTES, CheckpointManager
from .Constants import ENDPOINT_PING
from .SpyCloudSDK import SpyCloudSDK

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

SPYCLOUD_API_KEY = "API Key"
ENABLE_COMPASS = "Enable Compass"
SEVERITIES = "SEVERITIES"
VERIFY_SSL = "Verify SSL"
API_ROOT = "API Root"

MAX_WATCHLIST_WINDOW_HOURS = 2
COMPASS_LAST_RUN_DATE_KEY = "compass_last_run_date"

# Checkpoint for the modification-date pull (record_modification_date). The
# platform timestamp already holds the publish-date checkpoint, so this one
# lives in connector context.
WATCHLIST_MODIFICATION_CHECKPOINT_KEY = "watchlist_modification_checkpoint"
INITIAL_LOOKBACK_HOURS = 24

# Wall-clock budget for all fetching in one cycle, leaving the rest of the ~59s
# SecOps timeout for catalog enrichment, UDM conversion and return_package.
FETCH_TIME_BUDGET_SECONDS = 25

# Both Watchlist pulls (publish date and modification date) split their window
# into 2-hour chunks and fetch at most this many chunks per cycle, checkpointing
# at the end of the last chunk fetched. On a normal schedule the window is
# shorter than one chunk; the cap only matters when catching up a backlog (the
# first-run lookback or downtime), which then drains over later cycles instead
# of landing in one oversized return_package (~10 KB per alert).
#
# Each chunk is fetched whole, following every page in the same cycle. SpyCloud
# cursors expire after 2 minutes, so they are never carried across cycles.
WATCHLIST_MAX_CHUNKS_PER_CYCLE = 1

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

        # Progress (modification checkpoint, Compass daily gate) is
        # queued here during a cycle and only persisted via commit_pending()
        # after return_package succeeds, so a mid-cycle failure re-delivers
        # rather than skips records (integration guide 9.2).
        self._pending_context_writes: list[tuple[str, str]] = []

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

    def _get_watchlist_modification_time_window(self) -> tuple[str, str]:
        """Build the next modification-date window, mirroring the publish-date window.

        ``since`` is the saved modification checkpoint + 1 second, or a 24-hour
        lookback when there is no readable checkpoint. ``until`` trails now by the
        same ingestion lag as the publish-date window.
        """
        now = datetime.now(timezone.utc)
        until = self._format_iso_z(now - timedelta(minutes=DEFAULT_INGESTION_LAG_MINUTES))
        lookback = self._format_iso_z(now - timedelta(hours=INITIAL_LOOKBACK_HOURS))

        checkpoint_value = self._get_context_property(WATCHLIST_MODIFICATION_CHECKPOINT_KEY)
        if not checkpoint_value:
            return lookback, until

        try:
            return self._format_iso_z(self._parse_iso_z(checkpoint_value) + timedelta(seconds=1)), until
        except ValueError:
            self.siemplify.LOGGER.error(
                "Invalid Watchlist modification checkpoint found. Falling back to a 24-hour modification lookback."
            )
            return lookback, until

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
        modification: bool = False,
    ) -> tuple[list[SingleJson], str | None]:
        """Pull Watchlist records for a window, by publish date or by modification date.

        Returns ``(records, reached_until)``. ``reached_until`` is the end of the
        last chunk fetched, which is as far as the caller may checkpoint. It equals
        ``until`` only when the whole window was fetched this cycle, and is ``None``
        when nothing was fetched and the checkpoint must not move.
        """
        label = "Watchlist modification" if modification else "Watchlist"
        source = SOURCE_WATCHLIST_MODIFICATION if modification else SOURCE_WATCHLIST
        response: list[SingleJson] = []

        chunks = self._build_time_chunks(since=since, until=until, max_hours=MAX_WATCHLIST_WINDOW_HOURS)

        self.siemplify.LOGGER.info(
            f"{label} collection plan. "
            f"endpoint={WATCHLIST_ENDPOINT}, chunks={len(chunks)}, "
            f"chunks_this_cycle<={WATCHLIST_MAX_CHUNKS_PER_CYCLE}, "
            f"window={since} -> {until}, severities={self.severities}"
        )

        reached_until: str | None = None

        for index, (chunk_since, chunk_until) in enumerate(chunks, start=1):
            if index > WATCHLIST_MAX_CHUNKS_PER_CYCLE:
                self.siemplify.LOGGER.info(
                    f"{label} pull paused: per-cycle chunk cap ({WATCHLIST_MAX_CHUNKS_PER_CYCLE}) "
                    f"reached at {reached_until}; remaining chunks resume next cycle."
                )
                break
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                self.siemplify.LOGGER.info(
                    f"{label} pull paused: time budget reached at {reached_until}; remaining chunks resume next cycle."
                )
                break

            if modification:
                window = {"since_modification": chunk_since, "until_modification": chunk_until}
            else:
                window = {"since": chunk_since, "until": chunk_until}

            self.siemplify.LOGGER.info(
                f"Fetching {label} chunk {index}/{len(chunks)} from {WATCHLIST_ENDPOINT}: "
                f"{window}, severities={self.severities}"
            )

            chunk_response = self.sdk.breach_data.watchlist(severities=self.severities, **window) or []
            tagged_chunk_response = self._tag_records(chunk_response, source)
            response.extend(tagged_chunk_response)
            # Only advance past a chunk that was fully fetched, so a later pause
            # can never checkpoint over records this cycle did not deliver.
            reached_until = chunk_until

            self.siemplify.LOGGER.info(
                f"{label} chunk {index}/{len(chunks)} returned {len(tagged_chunk_response)} record(s)"
            )
            self._log_safe_samples(
                label=f"{label} chunk {index}/{len(chunks)}",
                records=tagged_chunk_response,
                is_test_run=is_test_run,
                limit=1,
            )

        self.siemplify.LOGGER.info(
            f"{label} total returned {len(response)} record(s); reached_until={reached_until} (window until={until})"
        )
        return response, reached_until

    def _run_watchlist_modification(self, deadline_monotonic: float) -> list[SingleJson]:
        """Pull records modified since the last modification checkpoint.

        Works like the publish-date pull. The new checkpoint is deferred and only
        saved after the records are delivered. A failure is logged and skipped so
        it never blocks the publish-date or Compass data; the checkpoint stays put
        and the next cycle retries the same window.
        """
        since, until = self._get_watchlist_modification_time_window()
        if self._parse_iso_z(since) >= self._parse_iso_z(until):
            self.siemplify.LOGGER.info(
                f"Modification window is not open yet (since={since} >= until={until}); skipping this cycle."
            )
            return []

        try:
            records, reached_until = self._run_watchlist(
                since=since,
                until=until,
                deadline_monotonic=deadline_monotonic,
                modification=True,
            )
        except Exception as e:
            self.siemplify.LOGGER.error(
                f"Failed to fetch Watchlist modification data. Continuing with normal Watchlist/Compass data: {e}"
            )
            return []

        if reached_until:
            self._defer_context_property(WATCHLIST_MODIFICATION_CHECKPOINT_KEY, reached_until)
        return records

    def _run_compass(
        self,
        since: str,
        until: str,
        is_test_run: bool = False,
    ) -> list[SingleJson]:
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

    def _maybe_run_compass(self, since: str, until: str) -> list[SingleJson]:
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

    def main(self, is_test_run: bool = False) -> tuple[list[SingleJson], str | None]:
        """Collect Watchlist (publish and modification date) and Compass records for one cycle.

        Args:
            is_test_run: Whether to run only the connectivity check and skip collection.

        Returns:
            A ``(records, checkpoint_until)`` tuple. ``checkpoint_until`` is the end of the
            publish-date window actually fetched, or None when the checkpoint must not move.
        """
        if is_test_run:
            self.siemplify.LOGGER.info(
                "Test mode enabled. Running connectivity check only; skipping "
                "Watchlist collection, Compass collection, and checkpoint updates."
            )
            self.test_connectivity()
            return [], None

        fetch_deadline = time.monotonic() + FETCH_TIME_BUDGET_SECONDS

        since, until = self.get_time_window()

        self.siemplify.LOGGER.info(f"since: {since}")
        self.siemplify.LOGGER.info(f"until: {until}")
        self.siemplify.LOGGER.info(f"severities: {self.severities}")
        self.siemplify.LOGGER.info(f"Compass enabled: {self.enable_compass}; is_test_run={is_test_run}")

        response: list[SingleJson] = []
        checkpoint_until = None

        # The window trails `now` by the ingestion-lag buffer, so a cycle running
        # sooner than that after the previous one has nothing mature to fetch yet.
        # Skip the pull and leave the checkpoint alone rather than querying (and
        # checkpointing past) a range SpyCloud has not finished indexing.
        if self._parse_iso_z(since) >= self._parse_iso_z(until):
            self.siemplify.LOGGER.info(
                f"Publish-date window is not open yet (since={since} >= until={until}); "
                "skipping the Watchlist pull this cycle and leaving the checkpoint unchanged."
            )
        else:
            watchlist_response, checkpoint_until = self._run_watchlist(
                since=since,
                until=until,
                deadline_monotonic=fetch_deadline,
            )
            response.extend(watchlist_response)

        response.extend(self._run_watchlist_modification(deadline_monotonic=fetch_deadline))

        if not self.enable_compass:
            self.siemplify.LOGGER.info("Compass collection is disabled by connector configuration.")
        elif time.monotonic() >= fetch_deadline:
            self.siemplify.LOGGER.info("Deferring Compass this cycle (time budget spent); will attempt next cycle.")
        else:
            response.extend(self._maybe_run_compass(since, until))

        self._log_safe_samples(
            label="Combined SpyCloud raw records",
            records=response,
            is_test_run=is_test_run,
            limit=3,
        )

        self.siemplify.LOGGER.info(f"SpyCloud manager returning {len(response)} record(s)")
        return response, checkpoint_until
