from __future__ import annotations

import dataclasses
import json
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from TIPCommon.extraction import extract_connector_param

from .CheckpointManager import DEFAULT_INGESTION_LAG_MINUTES, CheckpointManager
from .Constants import ENDPOINT_PING
from .SpyCloudSDK import SpyCloudSDK

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.types import SingleJson

SPYCLOUD_API_KEY = "API Key"
ENABLE_COMPASS = "Enable Compass"
SEVERITIES = "SEVERITIES"
VERIFY_SSL = "Verify SSL"
API_ROOT = "API Root"

# Checkpoints for the pulls that are not the publish-date Watchlist pull (that one
# uses the platform timestamp). Each lives in connector context and is saved
# only after the cycle's records are delivered.
WATCHLIST_MODIFICATION_CHECKPOINT_KEY = "watchlist_modification_checkpoint"
COMPASS_CHECKPOINT_KEY = "compass_checkpoint"
INITIAL_LOOKBACK_HOURS = 24

# Wall-clock budget for all fetching in one cycle, leaving the rest of the ~59s
# SecOps timeout for catalog enrichment, UDM conversion and return_package.
FETCH_TIME_BUDGET_SECONDS = 25

# Every pull (Watchlist by publish date, Watchlist by modification date, and
# Compass) splits its window into chunks of CHUNK_HOURS and fetches at most
# MAX_CHUNKS_PER_CYCLE of them per cycle, checkpointing at the end of the last
# chunk fetched. On a normal schedule the window is shorter than one chunk; the
# cap only matters when catching up a backlog (the first-run lookback or
# downtime), which then drains over later cycles instead of landing in one
# oversized return_package (~10 KB per alert).
#
# Each chunk is fetched whole, following every page in the same cycle. SpyCloud
# cursors expire after 2 minutes, so they are never carried across cycles.
CHUNK_HOURS = 2
MAX_CHUNKS_PER_CYCLE = 1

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


@dataclasses.dataclass(slots=True, frozen=True)
class _Pull:
    """One windowed SpyCloud query: how to fetch a chunk and how to tag its records."""

    label: str
    source: str
    endpoint: str
    fetch: Callable[[str, str], list[SingleJson] | None]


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

        # Progress (modification and Compass checkpoints) is
        # queued here during a cycle and only persisted via commit_pending()
        # after return_package succeeds, so a mid-cycle failure re-delivers
        # rather than skips records (integration guide 9.2).
        self._pending_context_writes: list[tuple[str, str]] = []

    def _parse_iso_z(self, value: str) -> datetime:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)

    def _format_iso_z(self, value: datetime) -> str:
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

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
        modification and Compass checkpoints from advancing ahead of delivery.
        """
        self._pending_context_writes = [(k, v) for (k, v) in self._pending_context_writes if k != key]
        self._pending_context_writes.append((key, value))

    def commit_pending(self) -> None:
        """Persist deferred progress. Call only after return_package succeeds."""
        for key, value in self._pending_context_writes:
            self._set_context_property(key, value)
        self._pending_context_writes = []

    def _get_checkpointed_window(self, checkpoint_key: str, label: str) -> tuple[str, str]:
        """Build the next window for a pull whose checkpoint lives in connector context.

        Mirrors the publish-date window: ``since`` is the saved checkpoint + 1
        second, or a 24-hour lookback when there is no readable checkpoint, and
        ``until`` trails now by the same ingestion lag.
        """
        now = datetime.now(timezone.utc)
        until = self._format_iso_z(now - timedelta(minutes=DEFAULT_INGESTION_LAG_MINUTES))
        lookback = self._format_iso_z(now - timedelta(hours=INITIAL_LOOKBACK_HOURS))

        checkpoint_value = self._get_context_property(checkpoint_key)
        if not checkpoint_value:
            return lookback, until

        try:
            return self._format_iso_z(self._parse_iso_z(checkpoint_value) + timedelta(seconds=1)), until
        except ValueError:
            self.siemplify.LOGGER.error(f"Invalid {label} checkpoint found. Falling back to a 24-hour lookback.")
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

    def _watchlist_pull(self) -> _Pull:
        return _Pull(
            label="Watchlist",
            source=SOURCE_WATCHLIST,
            endpoint=WATCHLIST_ENDPOINT,
            fetch=lambda since, until: self.sdk.breach_data.watchlist(
                since=since, until=until, severities=self.severities
            ),
        )

    def _modification_pull(self) -> _Pull:
        return _Pull(
            label="Watchlist modification",
            source=SOURCE_WATCHLIST_MODIFICATION,
            endpoint=WATCHLIST_ENDPOINT,
            fetch=lambda since, until: self.sdk.breach_data.watchlist(
                since_modification=since, until_modification=until, severities=self.severities
            ),
        )

    def _compass_pull(self) -> _Pull:
        return _Pull(
            label="Compass",
            source=SOURCE_COMPASS,
            endpoint=COMPASS_ENDPOINT,
            fetch=lambda since, until: self.sdk.compass.data(since=since, until=until),
        )

    def _run_pull(
        self,
        pull: _Pull,
        since: str,
        until: str,
        deadline_monotonic: float | None = None,
        is_test_run: bool = False,
    ) -> tuple[list[SingleJson], str | None]:
        """Fetch one pull's window chunk by chunk, within the per-cycle bounds.

        Returns ``(records, reached_until)``. ``reached_until`` is the end of the
        last chunk fetched, which is as far as the caller may checkpoint. It equals
        ``until`` only when the whole window was fetched this cycle, and is ``None``
        when nothing was fetched and the checkpoint must not move.
        """
        response: list[SingleJson] = []
        chunks = self._build_time_chunks(since=since, until=until, max_hours=CHUNK_HOURS)

        self.siemplify.LOGGER.info(
            f"{pull.label} collection plan. "
            f"endpoint={pull.endpoint}, chunks={len(chunks)}, "
            f"chunks_this_cycle<={MAX_CHUNKS_PER_CYCLE}, window={since} -> {until}"
        )

        reached_until: str | None = None

        for index, (chunk_since, chunk_until) in enumerate(chunks, start=1):
            if index > MAX_CHUNKS_PER_CYCLE:
                self.siemplify.LOGGER.info(
                    f"{pull.label} pull paused: per-cycle chunk cap ({MAX_CHUNKS_PER_CYCLE}) "
                    f"reached at {reached_until}; remaining chunks resume next cycle."
                )
                break
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                self.siemplify.LOGGER.info(
                    f"{pull.label} pull paused: time budget reached at {reached_until}; "
                    "remaining chunks resume next cycle."
                )
                break

            self.siemplify.LOGGER.info(
                f"Fetching {pull.label} chunk {index}/{len(chunks)} from {pull.endpoint}: "
                f"window={chunk_since} -> {chunk_until}"
            )

            tagged_chunk_response = self._tag_records(pull.fetch(chunk_since, chunk_until) or [], pull.source)
            response.extend(tagged_chunk_response)
            # Only advance past a chunk that was fully fetched, so a later pause
            # can never checkpoint over records this cycle did not deliver.
            reached_until = chunk_until

            self.siemplify.LOGGER.info(
                f"{pull.label} chunk {index}/{len(chunks)} returned {len(tagged_chunk_response)} record(s)"
            )
            self._log_safe_samples(
                label=f"{pull.label} chunk {index}/{len(chunks)}",
                records=tagged_chunk_response,
                is_test_run=is_test_run,
                limit=1,
            )

        self.siemplify.LOGGER.info(
            f"{pull.label} total returned {len(response)} record(s); "
            f"reached_until={reached_until} (window until={until})"
        )
        return response, reached_until

    def _run_checkpointed_pull(
        self,
        pull: _Pull,
        checkpoint_key: str,
        deadline_monotonic: float,
    ) -> list[SingleJson]:
        """Run a pull from its own connector-context checkpoint.

        Works like the publish-date pull. The new checkpoint is deferred and only
        saved after the records are delivered. A failure is logged and skipped so
        it never blocks the other pulls; the checkpoint stays put and the next
        cycle retries the same window.
        """
        since, until = self._get_checkpointed_window(checkpoint_key, pull.label)
        if self._parse_iso_z(since) >= self._parse_iso_z(until):
            self.siemplify.LOGGER.info(
                f"{pull.label} window is not open yet (since={since} >= until={until}); skipping this cycle."
            )
            return []

        try:
            records, reached_until = self._run_pull(pull, since, until, deadline_monotonic=deadline_monotonic)
        except Exception as e:
            self.siemplify.LOGGER.error(f"Failed to fetch {pull.label} data. Continuing with the other pulls: {e}")
            return []

        if reached_until:
            self._defer_context_property(checkpoint_key, reached_until)
        return records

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
    def _minimal_catalog_entry(entry: object) -> SingleJson:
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
        Content Hub test runs cannot bypass production since/until windows or
        connector checkpoints.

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
            watchlist_response, checkpoint_until = self._run_pull(
                self._watchlist_pull(),
                since=since,
                until=until,
                deadline_monotonic=fetch_deadline,
            )
            response.extend(watchlist_response)

        response.extend(
            self._run_checkpointed_pull(
                self._modification_pull(), WATCHLIST_MODIFICATION_CHECKPOINT_KEY, fetch_deadline
            )
        )

        if self.enable_compass:
            response.extend(self._run_checkpointed_pull(self._compass_pull(), COMPASS_CHECKPOINT_KEY, fetch_deadline))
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
