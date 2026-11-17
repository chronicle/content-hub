"""
Ingestion orchestrator — Flare poll → enrich → return findings for SOAR alerts.

Caller owns persistence (connector context) and AlertInfo packaging.
"""
from __future__ import annotations

import logging
import time
from typing import Optional

from .constants import (
    DEFAULT_FLARE_PAGE_SIZE,
    FETCH_MODE_ALERTS,
    FETCH_MODE_EVENTS,
    RISK_ID_TO_SEVERITY,
)
from .exceptions import FlareValidationException

# Leave time to package the full list and call return_package before SecOps
# kills the connector (PythonProcessTimeout).
INGEST_STOP_BUFFER_SECONDS = 90
from .utils import (
    default_backfill_start,
    format_flare_timestamp,
    max_event_timestamp,
    parse_csv_list,
    parse_iso_timestamp,
    resolve_selected_filters,
    safe_log,
    validate_backfill_range_days,
)


def _info(log, msg: str, *args) -> None:
    safe_log(log, "info", msg, *args)


def normalize_fetch_mode(value: str) -> str:
    """Map the connector dropdown to ``events`` or ``alerts``."""
    text = str(value or "").strip().lower()
    if text in ("", "events", "event", "fetch via events"):
        return FETCH_MODE_EVENTS
    if text in ("alerts", "alert", "fetch via alerts"):
        return FETCH_MODE_ALERTS
    raise FlareValidationException("Fetch Mode must be 'Events' or 'Alerts'.")


def _values_in_both(selected: list, allowed: list) -> list:
    """Keep UI filter values that the alert rule also allows. UI order is kept."""
    allowed_keys = {str(item).strip().lower() for item in allowed if str(item).strip()}
    kept = []
    seen = set()
    for item in selected or []:
        text = str(item).strip()
        key = text.lower()
        if text and key in allowed_keys and key not in seen:
            seen.add(key)
            kept.append(text)
    return kept


def risks_to_severities(risks) -> list:
    """Map alert rule risk ids (1-5) to Flare severity names, order preserved."""
    severities = []
    for risk in risks or []:
        try:
            key = int(risk)
        except (TypeError, ValueError):
            continue
        name = RISK_ID_TO_SEVERITY.get(key)
        if name and name not in severities:
            severities.append(name)
    return severities


def _event_uid(event: dict) -> str:
    meta = event.get("metadata") if isinstance(event, dict) else None
    if isinstance(meta, dict) and meta.get("uid"):
        return str(meta.get("uid"))
    return ""

logger = logging.getLogger(__name__)


def reconcile_checkpoint(
    tenant_state: dict,
    backfill_range_days: str = "0",
    config_snapshot: Optional[dict] = None,
    logger_instance=None,
) -> dict:
    """
    Record config snapshot for audit only — never reset the ingestion watermark.

    Matches Flare-App event ingestor: changing Backfill Range, Severity,
    Source Types, or Ingest Full Event does not trigger re-backfill. The
    watermark / cursor keep advancing from where ingestion left off.
    Backfill Range is used only to seed the first-run start when no
    watermark or cursor exists yet.
    """
    log = logger_instance or logger
    if not isinstance(tenant_state, dict):
        tenant_state = {}

    if tenant_state.get("next_token") and not tenant_state.get("last_next_token"):
        tenant_state["last_next_token"] = tenant_state.pop("next_token")

    # Normalize once so "05" and "5" compare equal and invalid values fail loudly.
    incoming_backfill = str(validate_backfill_range_days(backfill_range_days))

    if config_snapshot:
        saved = tenant_state.get("_config") or {}
        if not isinstance(saved, dict):
            saved = {}
        snapshot = dict(config_snapshot)
        snapshot["backfill_setting"] = incoming_backfill

        if saved and saved != snapshot:
            _info(
                log,
                "Connector config changed — keeping checkpoint watermark %s "
                "(no historical re-fetch).",
                tenant_state.get("last_processed_timestamp") or "(none)",
            )

        tenant_state["_config"] = snapshot
        tenant_state["last_historical_config"] = incoming_backfill

    # Seed initial window only before any watermark/cursor exists (first run).
    has_watermark = bool(tenant_state.get("last_processed_timestamp"))
    has_cursor = bool((tenant_state.get("last_next_token") or "").strip())
    if (
        not tenant_state.get("initial_backfill_start")
        and not has_watermark
        and not has_cursor
    ):
        tenant_state["initial_backfill_start"] = default_backfill_start(
            incoming_backfill
        )

    return tenant_state


class IngestionPipeline:
    """Fetch Flare pages and return enriched findings for AlertInfo packaging."""

    def __init__(
        self,
        flare_manager,
        tenant_id: int,
        severity_filter: str = "",
        source_types_filter: str = "",
        ingest_full_event: bool = True,
        backfill_range_days: str = "0",
        max_events: Optional[int] = None,
        fetch_mode: str = FETCH_MODE_EVENTS,
        deadline_monotonic: Optional[float] = None,
        logger_instance=None,
    ) -> None:
        self.flare = flare_manager
        self.tenant_id = int(tenant_id or 0)
        self.fetch_mode = normalize_fetch_mode(fetch_mode)
        # Keep raw user input; resolve against Flare catalogs in run().
        self.severity_filter_raw = severity_filter
        self.source_types_filter_raw = source_types_filter
        self.severities: list = parse_csv_list(severity_filter)
        self.source_types: list = parse_csv_list(source_types_filter)
        self.ingest_full_event = bool(ingest_full_event)
        # Store normalized integer days (0-180) so checkpoint compares stay stable.
        self.backfill_range_days = str(
            validate_backfill_range_days(backfill_range_days or "0")
        )
        self.max_events = max_events
        self.deadline_monotonic = deadline_monotonic
        self.logger = logger_instance or logger

    def _past_deadline(self) -> bool:
        """True when this run should stop paging and send what it already has."""
        if self.deadline_monotonic is None:
            return False
        return time.monotonic() >= self.deadline_monotonic

    def _log(self, level: str, msg: str, *args) -> None:
        safe_log(self.logger, level, msg, *args)

    def _resolve_filters(self) -> None:
        """
        Map connector Severity / Source Type filters to Flare API keys.

        Empty input → all values returned by Flare filter APIs (defaults).
        Specific input → case-insensitive match on key or display label.
        Source Types: a parent category (e.g. open_web / Open Web) expands to
        all nested sub-types from /events/filters/types.
        Invalid values raise FlareValidationException (shown in Testing/Logs).
        """
        severity_options = self.flare.list_severity_options()
        self.severities = resolve_selected_filters(
            self.severity_filter_raw,
            severity_options,
            "Severity Filter",
            allow_empty_as_all=True,
        )

        source_type_options = self.flare.list_source_type_options()
        user_types = parse_csv_list(self.source_types_filter_raw)
        if not user_types and not source_type_options:
            # Catalog unavailable and no user input → omit type filter (all types).
            self.source_types = []
            return

        self.source_types = resolve_selected_filters(
            self.source_types_filter_raw,
            source_type_options,
            "Source Types Filter",
            allow_empty_as_all=True,
        )

    def _config_snapshot(self) -> dict:
        return {
            "backfill_setting": self.backfill_range_days,
            "selected_severities": self.severities,
            "selected_types": self.source_types,
            "ingest_full_event": self.ingest_full_event,
        }

    def _prepare_events(self, items: list, seen: Optional[set] = None) -> tuple:
        """Enrich new events. UIDs already collected in this run are not enriched."""
        prepared = []
        skipped = 0
        for event in items:
            uid = _event_uid(event)
            if seen is not None and uid and uid in seen:
                skipped += 1
                continue
            if self.ingest_full_event:
                prepared.append(self.flare.enrich_event(event))
            else:
                prepared.append(event)
            if seen is not None and uid:
                seen.add(uid)
        return prepared, skipped

    def _drain_feed(
        self,
        state: dict,
        fetch_page,
        *,
        severities: Optional[list],
        source_types: Optional[list],
        remaining: Optional[int],
        seen: Optional[set] = None,
    ) -> tuple:
        """Page one feed until it ends or ``remaining`` new events are collected."""
        from_token = state.get("last_next_token") or None
        if isinstance(from_token, str) and not from_token.strip():
            from_token = None

        watermark_ts = format_flare_timestamp(state.get("last_processed_timestamp"))
        initial_backfill_start = format_flare_timestamp(
            state.get("initial_backfill_start")
            or default_backfill_start(self.backfill_range_days)
        )
        state["initial_backfill_start"] = initial_backfill_start

        if from_token:
            ingest_mode = "resume_cursor"
        elif watermark_ts:
            ingest_mode = "incremental"
        else:
            ingest_mode = "initial_backfill"

        running_watermark = watermark_ts
        total_fetched = 0
        skipped_duplicates = 0
        findings: list = []

        while True:
            if remaining is not None and total_fetched >= remaining:
                break
            if self._past_deadline():
                self._log(
                    "info",
                    "Stopping early to leave time to package and send the alerts. "
                    "Next run resumes from the saved cursor.",
                )
                break
            if running_watermark and not from_token:
                start_date = running_watermark
                start_date_op = "gt"
            else:
                start_date = initial_backfill_start
                start_date_op = "gte"

            result = fetch_page(
                from_token=from_token,
                size=DEFAULT_FLARE_PAGE_SIZE,
                severities=severities or None,
                source_types=source_types or None,
                start_date=start_date,
                start_date_op=start_date_op,
            )
            items = result.get("items") or []
            next_token = result.get("next")
            if next_token:
                from_token = next_token

            if not items:
                state["last_next_token"] = ""
                if total_fetched and running_watermark:
                    state["last_processed_timestamp"] = running_watermark
                break

            if remaining is not None:
                room = max(0, remaining - total_fetched)
                if room <= 0:
                    break
                items = items[:room]

            prepared, skipped = self._prepare_events(items, seen)
            findings.extend(prepared)
            skipped_duplicates += skipped
            total_fetched += len(prepared)

            # Newest matched_at on this page (search order is ascending).
            page_max_ts = max_event_timestamp(items)
            if page_max_ts:
                page_max_ts = format_flare_timestamp(page_max_ts) or page_max_ts
                page_dt = parse_iso_timestamp(page_max_ts)
                running_dt = parse_iso_timestamp(running_watermark)
                if page_dt and (running_dt is None or page_dt > running_dt):
                    running_watermark = page_max_ts

            state["last_next_token"] = from_token or ""
            # Advance past this page even when every event was already collected
            # from an earlier alert, so the next run does not read it again.
            if running_watermark and items:
                state["last_processed_timestamp"] = running_watermark
            state["initial_backfill_start"] = initial_backfill_start

            if remaining is not None and total_fetched >= remaining:
                break

            if not next_token:
                state["last_next_token"] = ""
                break

        # One line per feed, after every page in this run has been collected.
        if total_fetched and running_watermark:
            continuation = ""
            if state.get("last_next_token"):
                continuation = " More pages remain; the next run continues from the saved cursor."
            self._log(
                "info",
                "Fetched %s event(s); checkpoint watermark set to last event "
                "matched_at=%s.%s",
                total_fetched,
                running_watermark,
                continuation,
            )

        return findings, state, total_fetched, ingest_mode, skipped_duplicates

    def _identifier_rules(self, alerts: list) -> tuple:
        """Keep identifier and tenant rules for this tenant. Group rules are skipped."""
        selected: dict = {}
        skipped_groups = 0
        for alert in alerts or []:
            if not isinstance(alert, dict):
                continue
            alert_tenant = alert.get("tenant_id")
            if alert_tenant not in (None, "") and int(alert_tenant) != self.tenant_id:
                continue
            feed = alert.get("feed_definition") or {}
            if not isinstance(feed, dict):
                continue
            feed_type = str(feed.get("type") or "").strip().lower()
            if feed_type == "group":
                skipped_groups += 1
                continue
            if feed_type == "tenant" and feed.get("id") in (None, ""):
                feed_kind = "tenant"
                identifier_id = None
            elif feed_type == "identifier" and feed.get("id") not in (None, ""):
                feed_kind = "identifier"
                identifier_id = str(feed.get("id")).strip()
            else:
                continue
            alert_id = alert.get("id")
            rule_key = (
                str(alert_id).strip()
                if alert_id not in (None, "")
                else identifier_id
            )
            channel = alert.get("alert_channel") or {}
            if not isinstance(channel, dict):
                channel = {}
            search_types = []
            for type_name in alert.get("search_types") or []:
                text = str(type_name or "").strip()
                if text and text not in search_types:
                    search_types.append(text)
            risks = []
            for risk in alert.get("risks") or []:
                if risk in (None, ""):
                    continue
                if risk not in risks:
                    risks.append(risk)
            bucket = selected.setdefault(
                rule_key,
                {
                    "feed_kind": feed_kind,
                    "identifier_id": identifier_id,
                    "alert_id": alert_id,
                    "alert_name": alert.get("name"),
                    "alert_channel_id": channel.get("id"),
                    "alert_channel_name": channel.get("name"),
                    "alert_channel_type": channel.get("type"),
                    "search_types": search_types,
                    "risks": risks,
                },
            )
        return selected, skipped_groups

    def _run_events(self, checkpoint: Optional[dict]) -> dict:
        self._resolve_filters()
        state = reconcile_checkpoint(
            dict(checkpoint or {}),
            self.backfill_range_days,
            config_snapshot=self._config_snapshot(),
            logger_instance=self.logger,
        )
        findings, state, total_fetched, ingest_mode, _skipped = self._drain_feed(
            state,
            self.flare.fetch_events_page,
            severities=self.severities,
            source_types=self.source_types,
            remaining=self.max_events,
        )
        return {
            "ingest_mode": ingest_mode,
            "fetched": total_fetched,
            "findings": findings,
            "checkpoint": state,
            "resolved_severities": list(self.severities),
            "resolved_source_types": list(self.source_types),
            "message": f"Fetched {total_fetched} Flare event(s) ({ingest_mode}).",
        }

    def _run_alerts(self, checkpoint: Optional[dict]) -> dict:
        """List tenant alert rules, then search each identifier's event feed."""
        state = dict(checkpoint or {})
        feeds = state.get("alert_feeds")
        if not isinstance(feeds, dict):
            feeds = {}

        # Empty severity filter expands to the full catalog, then each rule
        # keeps only severities also on that rule. Categories are different:
        # a filled Source Types Filter keeps only values also on the rule;
        # an empty one sends that rule's search_types unchanged.
        self._resolve_filters()
        rules, skipped_groups = self._identifier_rules(self.flare.list_alert_rules())
        if not rules:
            if skipped_groups:
                empty_message = (
                    "No identifier alert rules were found for this tenant. "
                    f"{skipped_groups} group alert rule(s) were ignored. "
                    "No events were fetched. Create an identifier alert rule in "
                    "Flare, or turn off Fetch Via Alerts to use the tenant event feed."
                )
            else:
                empty_message = (
                    "No alert rules were found for this tenant, so no events were "
                    "fetched. Check that alert rules exist in Flare, or turn off "
                    "Fetch Via Alerts to use the tenant event feed."
                )
            self._log("info", empty_message)
            state["alert_feeds"] = feeds
            state["fetch_mode"] = FETCH_MODE_ALERTS
            return {
                "ingest_mode": FETCH_MODE_ALERTS,
                "fetched": 0,
                "findings": [],
                "checkpoint": state,
                "resolved_severities": list(self.severities),
                "resolved_source_types": list(self.source_types),
                "message": empty_message,
            }

        self._log(
            "info",
            "Found %s alert rule(s) for this tenant. Selected severities: %s. "
            "Selected categories: %s.",
            len(rules),
            ", ".join(self.severities) or "(none)",
            ", ".join(self.source_types) or "(none)",
        )

        findings: list = []
        seen: set = set()
        remaining = self.max_events
        for rule_key, rule in rules.items():
            if remaining is not None and remaining <= 0:
                break
            if self._past_deadline():
                self._log(
                    "info",
                    "Stopping early to leave time to package and send the alerts. "
                    "Next run resumes from the saved cursor.",
                )
                break
            identifier_id = rule["identifier_id"]
            alert_severities = risks_to_severities(rule.get("risks"))
            alert_types = [
                str(type_name).strip()
                for type_name in (rule.get("search_types") or [])
                if str(type_name).strip()
            ]
            severities = _values_in_both(self.severities, alert_severities)
            # Blank Source Types Filter means "use this alert rule's categories",
            # not the connector catalog. A filled filter keeps the overlap only.
            selected_categories = parse_csv_list(self.source_types_filter_raw)
            if selected_categories:
                source_types = _values_in_both(self.source_types, alert_types)
            else:
                source_types = list(alert_types)
            alert_label = "{} ({})".format(
                rule.get("alert_id"),
                rule.get("alert_name") or "unnamed",
            )
            self._log(
                "info",
                "Alert %s: UI severities=%s categories=%s; alert risks=%s "
                "search_types=%s; sending severities=%s categories=%s.",
                alert_label,
                list(self.severities),
                selected_categories or "(empty, using alert search_types)",
                alert_severities,
                alert_types,
                severities,
                source_types,
            )
            if not severities or not source_types:
                self._log(
                    "info",
                    "Skipping alert %s: no severity or category is in both the "
                    "config UI and the alert rule.",
                    alert_label,
                )
                continue
            feed_state = reconcile_checkpoint(
                dict(feeds.get(rule_key) or {}),
                self.backfill_range_days,
                config_snapshot={
                    "fetch_mode": FETCH_MODE_ALERTS,
                    "feed_kind": rule.get("feed_kind"),
                    "identifier_id": identifier_id,
                    "alert_id": rule.get("alert_id"),
                    "selected_severities": list(self.severities),
                    "selected_types": list(self.source_types),
                },
                logger_instance=self.logger,
            )
            if rule.get("feed_kind") == "tenant":
                fetch_page = self.flare.fetch_events_page
            else:
                def fetch_page(_identifier_id=identifier_id, **kwargs):
                    return self.flare.fetch_identifier_events_page(
                        _identifier_id, **kwargs
                    )

            feed_findings, feed_state, fetched_count, _mode, skipped_duplicates = self._drain_feed(
                feed_state,
                fetch_page,
                severities=severities,
                source_types=source_types,
                remaining=remaining,
                seen=seen,
            )
            feeds[rule_key] = feed_state
            self._log(
                "info",
                "Alert %s: fetched %s event(s); %s kept after dropping duplicates.",
                alert_label,
                fetched_count + skipped_duplicates,
                fetched_count,
            )
            if skipped_duplicates:
                self._log(
                    "info",
                    "Alert %s: skipped %s event(s) already fetched from an earlier alert.",
                    alert_label,
                    skipped_duplicates,
                )
            stamp = {
                "alert_id": rule.get("alert_id"),
                "alert_name": rule.get("alert_name"),
                "alert_channel_id": rule.get("alert_channel_id"),
                "alert_channel_name": rule.get("alert_channel_name"),
                "alert_channel_type": rule.get("alert_channel_type"),
                "search_types": list(rule.get("search_types") or []),
                "risks": list(rule.get("risks") or []),
            }
            for event in feed_findings:
                if isinstance(event, dict):
                    event["_flare_alert_rule"] = stamp
                findings.append(event)
            if remaining is not None:
                remaining = self.max_events - len(findings)

        state["alert_feeds"] = feeds
        state["fetch_mode"] = FETCH_MODE_ALERTS
        if not findings:
            message = (
                "No events were fetched from the alert rules. The selected "
                "severities or categories did not match any alert rule, or the "
                "matching rules returned no events."
            )
            self._log("info", message)
        else:
            message = (
                f"Fetched {len(findings)} event(s) from {len(rules)} alert rule(s)."
            )
        return {
            "ingest_mode": FETCH_MODE_ALERTS,
            "fetched": len(findings),
            "findings": findings,
            "checkpoint": state,
            "resolved_severities": list(self.severities),
            "resolved_source_types": list(self.source_types),
            "message": message,
        }

    def run(self, checkpoint: Optional[dict] = None) -> dict:
        """Fetch pages until exhausted or max_events; return findings + checkpoint."""
        if self.fetch_mode == FETCH_MODE_ALERTS:
            return self._run_alerts(checkpoint)
        return self._run_events(checkpoint)
