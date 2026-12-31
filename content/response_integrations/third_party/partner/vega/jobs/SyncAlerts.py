"""Sync Alerts — SecOps case description, insight, tags, and severity sync."""

from __future__ import annotations

import json
import re
import time
from typing import TYPE_CHECKING, Any

from soar_sdk.SiemplifyDataModel import InsightSeverity, InsightType
from soar_sdk.SiemplifyUtils import unix_now
from TIPCommon.base.job.base_sync_job import BaseSyncJob
from TIPCommon.base.job.job_case import JobCase
from TIPCommon.base.utils import merge_ids_by_timestamp
from TIPCommon.consts import COMMENTS_MODIFICATION_TIME_FILTER
from TIPCommon.exceptions import BaseSyncJobException
from TIPCommon.rest.soar_api import (
    add_tags_to_case_in_bulk,
    change_case_description,
    get_case_close_comment,
    get_case_overview_details,
    remove_case_tag,
)
from TIPCommon.soar_ops import get_users_profile_cards_with_pagination

from ..core import constants
from ..core.assignee_sync import (
    assignee_sync_direction,
    normalize_assignee_key,
    vega_single_assignee_email,
)
from ..core.case_insight import (
    build_case_description,
    build_incident_insight,
    incident_ids_from_soar_alert,
    should_write_incident_insight,
)
from ..core.comment_sync import (
    comment_fingerprint,
    iter_case_comments_to_vega,
    iter_vega_comments_to_case,
)
from ..core.label_sync import next_baseline, parse_baseline, plan_label_sync
from ..core.mapping import (
    incident_alert_stubs,
    is_graphql_alert_id,
    pending_case_tags,
    rank_signals,
    stale_vega_verdict_tags,
    vega_verdict_tag,
)
from ..core.severity_sync import (
    case_priority_sync_direction,
    is_incident_case_for_priority,
    priority_to_severity,
    record_updated_ms,
    severity_to_priority,
)
from ..core.status_sync import (
    format_secops_closure_for_vega,
    map_secops_close_reason_to_vega,
    map_vega_verdict_to_secops_close,
    normalize_vega_user_status,
    parse_vega_close_reason_mapping,
    secops_status_to_vega_user_status,
    should_suppress_vega_to_secops_close,
    status_sync_direction,
    vega_user_status_means_closed,
    vega_user_status_means_open,
)
from ..core.sync_bulk import incident_index_keys, ms_to_iso
from ..core.exceptions import VegaValidationException
from ..core.utils import (
    format_user_facing_error,
    normalize_api_root,
    parse_int_in_range,
    parse_iso_timestamp,
    require_secret,
    to_graphql_enum,
)
from ..core.VegaManager import VegaClientConfig, VegaManager

if TYPE_CHECKING:
    from collections.abc import Iterable

    from TIPCommon.types import SingleJson

_INSIGHT_TITLE = "Vega Incident"
# Keep merge helpers in this job file so packaging does not depend on Managers/case_dedup.py
# being present on every worker (JobsScrips can update without a Managers redeploy).
_INSTANCE_PATH_RE = re.compile(r"projects/[^/]+/locations/[^/]+/instances/[^/]+")
_SDK_CONFIG_FALLBACK_TOKENS = (
    "/projects/project/",
    "/locations/location/",
    "/instances/instance/",
)


def _can_merge_cases(primary_alerts: int, duplicate_alerts: int, max_alerts: int) -> bool:
    cap = max(0, int(max_alerts))
    if cap <= 0:
        return False
    return int(primary_alerts) + int(duplicate_alerts) <= cap


def _resolve_cases_merge_url(soar_job: Any) -> tuple[str | None, str]:
    """Build Chronicle v1beta ``cases:merge`` URL from SDK config, or ``(None, reason)``."""
    try:
        fmt = soar_job.sdk_config.one_platform_api_root_uri_format
    except AttributeError:
        return None, "sdk_config.one_platform_api_root_uri_format unavailable"
    if not fmt:
        return None, "sdk_config.one_platform_api_root_uri_format unavailable"
    try:
        base = fmt.format("v1beta")
    except Exception as exc:
        return None, f"sdk_config format failed: {exc}"
    if _INSTANCE_PATH_RE.search(base) and not any(t in base for t in _SDK_CONFIG_FALLBACK_TOKENS):
        return base.rstrip("/") + "/cases:merge", "sdk_config auto-detect"
    return None, "sdk_config missing or placeholder instance path"


def _incident_updated_ms(incident: SingleJson) -> int:
    raw = str(
        (incident or {}).get("lastUpdated")
        or (incident or {}).get("updatedAt")
        or (incident or {}).get("createdAt")
        or ""
    ).strip()
    parsed = parse_iso_timestamp(raw) if raw else None
    if not parsed:
        return 0
    return int(parsed.timestamp() * 1000)


class SyncAlerts(BaseSyncJob[VegaManager]):
    """Merge duplicate Vega cases; sync description, insight, tags, and severity."""

    def __init__(self) -> None:
        super().__init__(
            job_name=constants.SYNC_ALERTS_SCRIPT_NAME,
            context_identifier=constants.SYNC_ALERTS_IDENTIFIER,
            tags_identifiers=[constants.SYNC_ALERTS_TAG],
        )
        self.sync_limit = constants.CASES_SYNC_LIMIT
        # tipcommon default (30) blocks large Vega cases after small tagged cases burn the budget
        self.product_alerts_limit = 0
        self.manager: VegaManager | None = None
        # Run-level Vega payloads: bulk fetch once, reuse for tags + severity.
        self._vega_incident_by_id: dict[str, SingleJson] = {}
        self._case_vega_cache: dict[str, SingleJson] = {}
        # SecOps case overviews loaded once per run (dedup + sync share them); None = load failed.
        self._case_overview_cache: dict[str, Any] = {}
        # Insight watermark per case (read once in preload) and the run's top-signal href rows.
        self._insight_ms_by_case: dict[str, int] = {}
        self._top_signal_records: list[SingleJson] = []
        self._vega_close_reason_mapping: dict[str, str] | None = None
        # Label sync: org labels (casefold name → id) and the "Google SecOps" category id, loaded on first need.
        self._vega_label_ids: dict[str, str] | None = None
        self._label_category_id: str | None = None
        self._deadline: float | None = None

    def _init_api_clients(self) -> None:
        # Defer client construction until _validate_params validates all fields.
        return None

    def _validate_params(self) -> None:
        # Validate every configurable field before auth or sync so all invalid values are logged and fail the job.
        errors: list[str] = []

        def _check(callback: Any) -> Any:
            try:
                return callback()
            except VegaValidationException as exc:
                text = str(exc).strip()
                if text and text not in errors:
                    errors.append(text)
                return None

        env_name = str(getattr(self.params, "environment_name", "") or "").strip()
        if not env_name:
            errors.append(f"{constants.PARAM_ENVIRONMENT_NAME} is required. Enter a valid {constants.PARAM_ENVIRONMENT_NAME}.")

        _check(lambda: normalize_api_root(getattr(self.params, "api_root", None)))
        _check(lambda: require_secret(getattr(self.params, "access_key_id", None), constants.PARAM_ACCESS_KEY_ID))
        _check(lambda: require_secret(getattr(self.params, "access_key", None), constants.PARAM_ACCESS_KEY))
        _check(
            lambda: parse_int_in_range(
                getattr(self.params, "max_hours_backwards", None),
                constants.PARAM_MAX_HOURS_BACKWARDS,
                constants.MAX_HOURS_BACKWARDS_MIN,
                constants.MAX_HOURS_BACKWARDS_MAX,
            )
        )
        max_alerts = _check(self._max_alerts_in_case)

        raw_mapping = getattr(self.params, constants.VEGA_CLOSE_REASON_MAPPING_PARAM_ATTR, None)
        if raw_mapping is not None and str(raw_mapping).strip():
            _, mapping_err = parse_vega_close_reason_mapping(
                raw_mapping if isinstance(raw_mapping, str) else str(raw_mapping)
            )
            if mapping_err:
                errors.append(
                    f"{constants.PARAM_VEGA_CLOSE_REASON_MAPPING} must be a valid JSON object "
                    "mapping Vega verdicts to SecOps close reasons."
                )

        if errors:
            for item in errors:
                self.logger.error(item)
            msg = "\n".join(errors)
            self.error_msg = msg
            raise VegaValidationException(msg)

        if self.manager is None:
            self.manager = VegaManager(
                VegaClientConfig(
                    api_root=self.params.api_root,
                    access_key_id=self.params.access_key_id,
                    access_key=self.params.access_key,
                    verify_ssl=bool(getattr(self.params, "verify_ssl", True)),
                ),
                logger_instance=self.logger,
            )

        try:
            self.manager.test_connection()
        except Exception as exc:
            msg = format_user_facing_error(exc)
            self.logger.error(msg)
            self.error_msg = msg
            raise VegaValidationException(msg) from None

        self.logger.info(
            f"Max Alerts in Case validated: {max_alerts} "
            f"(allowed {constants.MAX_ALERTS_IN_CASE_MIN}-{constants.MAX_ALERTS_IN_CASE_MAX})."
        )

    def get_last_run_time(self) -> int:
        """Resolve the sync window start from Max Hours Backwards.

        tipcommon uses ``max(now - hours, watermark)``. With hours=0 that becomes
        ``now``, so cases created between runs are skipped. Treat 0 as
        incremental-from-watermark (first run seeds at now).
        """
        try:
            hours = int(getattr(self.params, "max_hours_backwards", 0) or 0)
        except (TypeError, ValueError):
            hours = 0
        if hours > 0:
            return super().get_last_run_time()

        # Public SOAR context API (same store BaseSyncJob uses for its watermark).
        raw = self.soar_job.get_job_context_property(
            self.name_id,
            self.soar_job.TIMESTAMP_KEY,
        )
        try:
            last_ms = int(raw or 0)
        except (TypeError, ValueError):
            last_ms = 0
        result = last_ms if last_ms > 0 else int(unix_now())
        self.logger.info(f"Last success time (Max Hours Backwards=0). Unix:{result}")
        return result

    def _max_alerts_in_case(self) -> int:
        try:
            return parse_int_in_range(
                getattr(self.params, constants.MAX_ALERTS_IN_CASE_PARAM_ATTR, None),
                constants.PARAM_MAX_ALERTS_IN_CASE,
                constants.MAX_ALERTS_IN_CASE_MIN,
                constants.MAX_ALERTS_IN_CASE_MAX,
                default=constants.MAX_ALERTS_IN_CASE_DEFAULT,
            )
        except VegaValidationException as exc:
            raise VegaValidationException(
                f"{exc} Keep Max Alerts in Case less than or equal to the Alerts "
                "Grouping setting for max alerts grouped into a case."
            ) from exc

    def _extract_product_ids_from_case(self, job_case: JobCase) -> list[str]:
        """Incident UUID from alert ticket_id / grouping: ``Vega:incident:<uuid>``."""
        ids: set[str] = set()
        for alert in job_case.case_detail.alerts or []:
            ids.update(incident_ids_from_soar_alert(alert))
        return sorted(ids)

    def _reset_vega_run_cache(self) -> None:
        self._vega_incident_by_id = {}
        self._case_vega_cache = {}
        self._case_overview_cache = {}
        self._insight_ms_by_case = {}
        self._top_signal_records = []
        self._vega_label_ids = None
        self._label_category_id = None

    def _time_up(self) -> bool:
        return self._deadline is not None and time.monotonic() >= self._deadline

    def _case_overview(self, case_id: str) -> Any:
        """SecOps case overview, loaded at most once per run. None when it cannot be loaded."""
        case_id = str(case_id)
        if case_id not in self._case_overview_cache:
            try:
                self._case_overview_cache[case_id] = get_case_overview_details(
                    self.soar_job,
                    case_id,
                    case_expand=["tags"],
                    alert_expand=["ClosureDetails"],
                )
            except Exception as exc:
                self.logger.warn(f"Unable to load overview for case {case_id}: {exc}")
                self._case_overview_cache[case_id] = None
        return self._case_overview_cache[case_id]

    def _store_incident(self, record: SingleJson) -> None:
        if not isinstance(record, dict):
            return
        for key in incident_index_keys(record):
            self._vega_incident_by_id[key] = record

    def _lookup_incident(self, incident_id: str) -> SingleJson:
        return self._vega_incident_by_id.get(str(incident_id or "").strip()) or {}

    def _recent_window_variables(self) -> SingleJson:
        last_run = int(self.last_run_time or 0)
        now_ms = int(self._cached_unix_now or 0)
        variables: SingleJson = {
            "from": constants.ALERT_ID_LOOKUP_FROM,
            "updatedFrom": (
                ms_to_iso(last_run) if last_run > 0 else constants.ALERT_ID_LOOKUP_FROM
            ),
        }
        if now_ms > 0:
            variables["updatedTo"] = ms_to_iso(now_ms)
        return variables

    def _recent_max_records(self) -> int:
        return max(int(constants.VEGA_SYNC_RECENT_MAX), int(self.sync_limit) * 20)

    def _fetch_recent_vega_incidents(self) -> list[SingleJson]:
        """One time-window getIncidents(updatedFrom) for product-side discovery."""
        if not self.manager:
            return []
        max_records = self._recent_max_records()
        try:
            rows = self.manager.get_incidents(self._recent_window_variables(), max_records=max_records) or []
        except Exception as exc:
            self.logger.warn(f"Unable to fetch recently updated Vega incidents: {exc}")
            return []
        if len(rows) >= max_records:
            self.logger.warn(
                f"Vega recent-incident pull hit soft cap ({max_records}); "
                "remaining updates defer to the next run."
            )
        for row in rows:
            if isinstance(row, dict):
                self._store_incident(row)
        self.logger.info(f"Loaded {len(rows)} recently updated Vega incident(s) for sync discovery.")
        return [row for row in rows if isinstance(row, dict)]

    def _preload_batch_vega_data(self, cases: list[JobCase]) -> None:
        """One incident lookup, plus one top-signal href lookup, for the whole sync batch."""
        if not self.manager or not cases:
            return
        incident_ids: list[str] = []
        seen_incidents: set[str] = set()
        case_incident_ids: dict[str, list[str]] = {}
        for job_case in cases:
            case_id = str(job_case.case_detail.id_)
            ids = self._extract_product_ids_from_case(job_case)
            case_incident_ids[case_id] = ids
            for incident_id in ids:
                if incident_id not in seen_incidents:
                    seen_incidents.add(incident_id)
                    incident_ids.append(incident_id)

        missing_incidents = [item for item in incident_ids if item not in self._vega_incident_by_id]
        if missing_incidents:
            try:
                fetched = self.manager.get_incidents_by_ids(missing_incidents)
            except Exception as exc:
                self.logger.warn(f"Unable to batch-fetch Vega incidents for sync batch: {exc}")
                fetched = {}
            for key, record in (fetched or {}).items():
                if isinstance(record, dict):
                    self._store_incident(record)
                    self._vega_incident_by_id[str(key)] = record

        for job_case in cases:
            case_id = str(job_case.case_detail.id_)
            for candidate in case_incident_ids.get(case_id) or []:
                incident = self._lookup_incident(candidate)
                if incident:
                    self._case_vega_cache[case_id] = {"incident": incident, "incident_id": candidate}
                    break
            else:
                self._case_vega_cache[case_id] = {"incident": {}, "incident_id": ""}
        self.logger.info(f"Preloaded Vega data for {len(cases)} case(s): {len(incident_ids)} incident id(s).")
        self._preload_top_signal_hrefs(cases)

    def _preload_top_signal_hrefs(self, cases: list[JobCase]) -> None:
        """One getAlerts for the top-signal links of every insight this run will write."""
        signal_ids: list[str] = []
        for job_case in cases:
            if job_case.case_detail.is_closed:
                continue
            case_id = str(job_case.case_detail.id_)
            incident = (self._case_vega_cache.get(case_id) or {}).get("incident") or {}
            if not incident:
                continue
            last_ms = self._insight_watermark_ms(case_id)
            self._insight_ms_by_case[case_id] = last_ms
            if not should_write_incident_insight(_incident_updated_ms(incident), last_ms):
                continue
            # Same ranking and limit as the insight's Top Signals list.
            for stub in rank_signals(incident_alert_stubs(incident), 10):
                signal_ids.append(str(stub.get("alertId") or stub.get("id") or "").strip())
        signal_ids = [item for item in dict.fromkeys(signal_ids) if item]
        if not signal_ids or not self.manager:
            return
        # shortcut: one batch only; 50 cases x 10 ids stays under the 1000-id limit, chunk if CASES_SYNC_LIMIT grows past 100.
        signal_ids = signal_ids[: constants.ALERT_ID_LOOKUP_BATCH]
        graphql_ids = [item for item in signal_ids if is_graphql_alert_id(item)]
        other_ids = [item for item in signal_ids if not is_graphql_alert_id(item)]
        for key, ids in (("alertIds", graphql_ids), ("vegaAlertIds", other_ids)):
            if not ids:
                continue
            variables: SingleJson = {
                "from": constants.ALERT_ID_LOOKUP_FROM,
                "updatedFrom": constants.ALERT_ID_LOOKUP_FROM,
                key: ids,
            }
            try:
                rows = self.manager.get_alert_links(variables, max_records=len(ids), page_size=len(ids)) or []
            except Exception as exc:
                # Insight still writes, just without signal links.
                self.logger.warn(f"Unable to fetch top-signal links for {len(ids)} alert id(s): {exc}")
                continue
            self._top_signal_records.extend(row for row in rows if isinstance(row, dict))
        self.logger.info(
            f"Loaded {len(self._top_signal_records)} top-signal link(s) for {len(signal_ids)} alert id(s)."
        )

    def _perform_job(self) -> None:
        """BaseSyncJob flow plus a time budget.

        When the budget runs out, no new case is started; the run still ends as a
        success and ``_finalize_job`` saves the watermark at the last finished case,
        so the next run continues from there.
        """
        budget = constants.SYNC_JOB_TIME_BUDGET_SECONDS
        self._deadline = time.monotonic() + budget
        try:
            self._cached_unix_now = unix_now()
            self.last_run_time = self.get_last_run_time()
            self.current_run_latest_timestamp_ms = self.last_run_time
            self.processed_items = self._read_ids()
            self.job_cases_to_sync = self._get_cases_to_sync()
            case_ids = [job_case.case_detail.id_ for job_case in self.job_cases_to_sync]
            self.logger.info(f"Found {len(self.job_cases_to_sync)} case ids to sync: {case_ids}")

            finished: list[tuple[str, int]] = []
            for job_case in self.job_cases_to_sync:
                if self._time_up():
                    self.logger.warn(
                        f"Job time budget ({budget}s) reached after {len(finished)}/"
                        f"{len(self.job_cases_to_sync)} case(s). Saving watermark at the last "
                        "finished case; remaining cases continue next run."
                    )
                    break
                job_case.case_comments = self.soar_job.fetch_case_comments(
                    case_id=job_case.case_detail.id_,
                    time_filter_type=COMMENTS_MODIFICATION_TIME_FILTER,
                    from_timestamp=self.last_run_time,
                )
                self.map_product_data_to_case(job_case=job_case)
                self.sync_labels(job_case)
                self.sync_comments(job_case)
                self.sync_severity(job_case)
                self.sync_assignee(job_case)
                self.sync_status(job_case)
                finished.append((str(job_case.case_detail.id_), job_case.modification_time))

            # Cases are in ascending updateTime order, so the last finished one is a safe watermark.
            self.sorted_modified_ids = finished
            self.job_completed_successfully = True

        except Exception as e:
            self.logger.exception(f"An unexpected error occurred during the sync cycle: {e}")
            msg = f"An unexpected error occurred during the sync cycle: {e}"
            raise BaseSyncJobException(msg) from e

        finally:
            self._finalize_job()

    def _get_cases_to_sync(self) -> list[JobCase]:
        """Base flow, but list cases once and reuse the overviews dedup already loaded.

        The base also re-lists ``processed_items`` ids with the same time/tag filter,
        which only returns a subset of the window list, so that call is skipped.
        """
        self._reset_vega_run_cache()
        window_ids = self._get_case_ids_by_timestamp()
        # Merge first for the job time range; only then description/insight sync.
        merged_away = self._dedupe_vega_cases(window_ids)
        sorted_ids = [(cid, ts) for cid, ts in window_ids if str(cid) not in merged_away]
        sorted_ids = merge_ids_by_timestamp(
            sorted_ids,
            self.modified_synced_case_ids_by_product([], sorted_ids),
        )

        cases: list[JobCase] = []
        prepared_ids: list[tuple[str, int]] = []
        for case_id, modification_time in sorted_ids[: self.sync_limit]:
            if self._time_up():
                self.logger.warn("Job time budget reached while preparing cases; the rest continue next run.")
                break
            details = self._case_overview(case_id)
            if details is None:
                continue
            # Same in-place prep as BaseSyncJob (product_alerts_limit is 0 for this job).
            details.alerts = list(reversed(details.alerts))
            job_case = JobCase(case_detail=details, modification_time=modification_time)
            incident_ids = self._extract_product_ids_from_case(job_case)
            if incident_ids:
                self.processed_items[str(case_id)] = incident_ids
                cases.append(job_case)
                prepared_ids.append((str(case_id), modification_time))
        self.sorted_modified_ids = prepared_ids
        self._preload_batch_vega_data(cases)
        # Base job advances watermark to sorted_modified_ids[-1] after a successful
        # run (sync_limit batch). Log when more cases remain for the next tick.
        prepared = len(self.sorted_modified_ids or [])
        if prepared >= self.sync_limit:
            last_ts = self.sorted_modified_ids[-1][1] if self.sorted_modified_ids else 0
            self.logger.info(
                f"Sync batch full ({prepared}/{self.sync_limit}). "
                f"Watermark will move to {last_ts} so the next run continues "
                "with the following cases."
            )
        elif prepared:
            self.logger.info(
                f"Sync batch {prepared}/{self.sync_limit}. Watermark advances to the last case in this set."
            )
        return cases

    def modified_synced_case_ids_by_product(
        self,
        incident_ids: list[str] | Iterable[str],
        sorted_modified_ids: list[tuple[str, int]],
    ) -> list[tuple[str, int]]:
        """Re-queue when a tracked Vega incident changed since last_run.

        Uses one time-window getIncidents(updatedFrom) instead of fetching every
        tracked id. Watermark: prefer SecOps updateTime; else clamp Vega time.
        """
        del incident_ids  # discovery is time-window based; id_map still gates matches
        if not self.manager:
            return []
        id_map: dict[str, str] = {}
        for case_id, product_ids in self.processed_items.items():
            for product_id in product_ids or []:
                id_map[str(product_id)] = str(case_id)
        if not id_map:
            return []
        last_run = int(self.last_run_time or 0)
        secops_time = {str(case_id): int(ts) for case_id, ts in (sorted_modified_ids or [])}
        now_ms = int(self._cached_unix_now or 0)
        results: list[tuple[str, int]] = []
        seen_cases: set[str] = set()

        def _queue_case(case_id: str, updated_ms: int) -> None:
            if not case_id or case_id in seen_cases or updated_ms <= last_run:
                return
            seen_cases.add(case_id)
            if case_id in secops_time:
                ts = secops_time[case_id]
            elif now_ms > 0:
                ts = min(updated_ms, now_ms)
            else:
                ts = updated_ms
            if ts <= last_run:
                ts = last_run + 1
            results.append((case_id, ts))

        for incident in self._fetch_recent_vega_incidents():
            case_id = ""
            for key in incident_index_keys(incident):
                case_id = id_map.get(key) or ""
                if case_id:
                    break
            _queue_case(case_id, _incident_updated_ms(incident))

        return results

    def _dedupe_vega_cases(self, candidates: list[tuple[str, int]]) -> set[str]:
        """Priority step: merge duplicate Vega-tagged cases in the job time range.

        Merges open cases that share one Vega incident id (oldest wins) with no
        comment/tag. A duplicate that would exceed Max Alerts in Case is not merged;
        it gets one "extra case" wall note instead. Incident ids for cases synced before come from ``processed_items``;
        only new cases, and cases that turn out to be in a duplicate group, load an
        overview. Returns the case ids merged away.
        """
        merged_away: set[str] = set()
        self.logger.info("Vega case dedup starting (priority before description/insight sync).")
        if not candidates:
            self.logger.info("Vega case dedup: no Vega-tagged cases in job time range.")
            return merged_away

        merge_url, source = _resolve_cases_merge_url(self.soar_job)
        if not merge_url:
            self.logger.warn(f"Skip Vega case dedup: cases:merge URL unresolved ({source}).")
            return merged_away

        by_incident: dict[str, list[str]] = {}
        overview_loads = 0
        for case_id, _update_time in candidates:
            if self._time_up():
                self.logger.warn("Job time budget reached during dedup scan; skipping remaining dedup.")
                return merged_away
            case_id = str(case_id)
            incident_ids = list(self.processed_items.get(case_id) or [])
            if not incident_ids:
                details = self._case_overview(case_id)
                overview_loads += 1
                if details is None or getattr(details, "is_closed", False):
                    continue
                for alert in getattr(details, "alerts", None) or []:
                    incident_ids.extend(incident_ids_from_soar_alert(alert))
            for incident_id in dict.fromkeys(incident_ids):
                by_incident.setdefault(str(incident_id), []).append(case_id)

        dup_groups = {
            incident_id: list(dict.fromkeys(case_ids))
            for incident_id, case_ids in by_incident.items()
            if len(set(case_ids)) > 1
        }
        if not dup_groups:
            self.logger.info(
                f"Vega case dedup: {len(candidates)} case(s) in range "
                f"({overview_loads} new case overview(s) loaded), no duplicate "
                "incident pairs. Continuing with sync."
            )
            return merged_away

        self.logger.info(
            f"Vega case dedup via {source}: {len(dup_groups)} incident(s) with "
            f"duplicate cases in time range ({len(candidates)} Vega-tagged case(s))."
        )

        max_alerts = self._max_alerts_in_case()
        merged = 0
        skipped_limit = 0
        for incident_id, case_ids in dup_groups.items():
            rows: list[dict[str, Any]] = []
            for case_id in case_ids:
                if self._time_up():
                    self.logger.warn("Job time budget reached during dedup merge; skipping remaining dedup.")
                    return merged_away
                if case_id in merged_away:
                    continue
                details = self._case_overview(case_id)
                if details is None or getattr(details, "is_closed", False):
                    continue
                rows.append(
                    {
                        "case_id": case_id,
                        "start_time": int(getattr(details, "creation_time_unix_time_ms", 0) or 0),
                        "alert_count": len(getattr(details, "alerts", None) or []),
                    }
                )
            ordered = sorted(rows, key=lambda item: int(item["start_time"]))
            if len(ordered) < 2:
                continue
            primary = ordered[0]
            primary_count = int(primary["alert_count"])
            for dup in ordered[1:]:
                dup_count = int(dup["alert_count"])
                if not _can_merge_cases(primary_count, dup_count, max_alerts):
                    skipped_limit += 1
                    self.logger.info(
                        f"Skip merge {dup['case_id']} → {primary['case_id']} for incident "
                        f"{incident_id}: {primary_count}+{dup_count} exceeds "
                        f"Max Alerts in Case={max_alerts}."
                    )
                    continue
                try:
                    if self._merge_cases(merge_url, primary["case_id"], dup["case_id"]):
                        merged += 1
                        primary_count += dup_count
                        merged_away.add(dup["case_id"])
                        self.processed_items.pop(dup["case_id"], None)
                        self._case_overview_cache.pop(dup["case_id"], None)
                        # Primary gained alerts; reload it for sync.
                        self._case_overview_cache.pop(primary["case_id"], None)
                except Exception as exc:
                    self.logger.warn(f"Failed to merge case {dup['case_id']} into {primary['case_id']}: {exc}")

        if skipped_limit:
            self.logger.warn(
                f"Vega case dedup finished with {skipped_limit} unmerged pair(s) "
                f"(over Max Alerts in Case). merged={merged}. Continuing with sync."
            )
        else:
            self.logger.info(
                f"Vega case dedup done. merged={merged}. No remaining mergeable "
                "duplicates in time range. Continuing with sync."
            )
        return merged_away

    def _merge_cases(self, merge_url: str, primary_case_id: str, duplicate_case_id: str) -> bool:
        """POST cases:merge with no comment or tag."""
        try:
            dup_id = int(duplicate_case_id)
            primary_id = int(primary_case_id)
        except (TypeError, ValueError):
            self.logger.warn(
                f"Skipping merge: non-integer case ids (dup={duplicate_case_id!r} primary={primary_case_id!r})."
            )
            return False
        body = {"casesIds": [dup_id, primary_id], "caseToMergeWith": primary_id}
        self.logger.info(f"Merging case {duplicate_case_id} into {primary_case_id} (no comment/tag).")
        resp = self.soar_job.session.post(merge_url, json=body)
        resp.raise_for_status()
        try:
            result = resp.json() or {}
        except ValueError:
            result = {}
        errors = result.get("errors") or []
        if not bool(result.get("isRequestValid", True)) or errors:
            self.logger.warn(f"cases.merge failed for {duplicate_case_id} → {primary_case_id}: {errors or result}")
            return False
        return True

    def map_product_data_to_case(self, job_case: JobCase) -> None:
        if not self.manager:
            return
        # SecOps rejects description/insight writes on closed cases (400 / errorCode 2000).
        if job_case.case_detail.is_closed:
            self.logger.info(f"Skipping description/insight on closed case {job_case.case_detail.id_}.")
            return
        case_id = str(job_case.case_detail.id_)
        incident, incident_id = self._resolve_case_incident(job_case)
        if not incident:
            return
        self._case_vega_cache[case_id] = {"incident": incident, "incident_id": incident_id}
        signals_in_case = len(job_case.case_detail.alerts or [])
        try:
            total_signals = int(incident.get("alertsCount") or signals_in_case)
        except (TypeError, ValueError):
            total_signals = signals_in_case
        self._sync_case_description(job_case, incident)
        self._sync_case_insight(job_case, incident, signals_in_case, total_signals)
        self._sync_vega_tags(job_case, incident)

    def _case_tag_names(self, job_case: JobCase) -> list[str]:
        names: list[str] = []
        for raw in getattr(job_case.case_detail, "tags", None) or []:
            if isinstance(raw, dict):
                name = str(raw.get("name") or raw.get("displayName") or raw.get("Name") or "").strip()
            else:
                name = str(getattr(raw, "name", None) or getattr(raw, "displayName", None) or raw).strip()
            if name:
                names.append(name)
        return names

    def _sync_vega_tags(self, job_case: JobCase, incident: SingleJson) -> None:
        """Keep the "Vega" tag and the current "Vega Verdict:" tag; labels sync in ``sync_labels``."""
        existing = self._case_tag_names(job_case)
        # Keep the integration tag so SyncAlerts still finds the case next run.
        wanted = [constants.SYNC_ALERTS_TAG]
        verdict_tag = vega_verdict_tag(incident)
        if verdict_tag:
            wanted = [*wanted, verdict_tag]
        pending = pending_case_tags(wanted, existing)
        case_id = int(job_case.case_detail.id_)
        for tag in stale_vega_verdict_tags(existing, verdict_tag):
            try:
                remove_case_tag(chronicle_soar=self.soar_job, case_id=case_id, tag=tag)
                self.logger.info(f"Removed stale Vega verdict tag on case {case_id}: {tag}.")
            except Exception as exc:
                self.logger.warn(f"Unable to remove tag {tag!r} on case {case_id}: {exc}")
        if not pending:
            return
        try:
            add_tags_to_case_in_bulk(self.soar_job, [case_id], pending)
            self.logger.info(f"Added Vega tag(s) on case {case_id}: {', '.join(pending)}.")
        except Exception as exc:
            self.logger.warn(f"Unable to add Vega tags on case {case_id}: {exc}")

    def _update_case_description(self, case_id: int, description: str) -> None:
        change_case_description(self.soar_job, case_id, description)

    def _sync_case_description(self, job_case: JobCase, incident: SingleJson) -> None:
        description = build_case_description(incident)
        if not description:
            return
        current = str(getattr(job_case.case_detail, "description", None) or "").strip()
        if description == current:
            return
        case_id = int(job_case.case_detail.id_)
        try:
            self._update_case_description(case_id, description)
            self.logger.info(f"Updated description on case {case_id}.")
        except Exception as exc:
            self.logger.warn(f"Unable to set description on case {case_id}: {exc}")

    def _insight_watermark_ms(self, case_id: int | str) -> int:
        raw = self.soar_job.get_context_property(
            context_type=1,
            identifier=str(case_id),
            property_key=constants.CASE_INSIGHT_INCIDENT_UPDATED_MS_KEY,
        )
        text = str(raw or "").strip()
        if not text:
            return 0
        try:
            return int(text)
        except ValueError:
            return 0

    def _mark_insight_watermark(self, case_id: int | str, incident_ms: int) -> None:
        # Only persist Vega UTC stamps — never wall-clock, or updates look "already current".
        if incident_ms <= 0:
            self.logger.warn(
                f"Skipping insight watermark on case {case_id}: Vega lastUpdated/updatedAt missing."
            )
            return
        try:
            self.soar_job.set_context_property(
                context_type=1,
                identifier=str(case_id),
                property_key=constants.CASE_INSIGHT_INCIDENT_UPDATED_MS_KEY,
                property_value=str(incident_ms),
            )
        except Exception as exc:
            self.logger.warn(f"Unable to store insight watermark on case {case_id}: {exc}")

    def _sync_case_insight(
        self,
        job_case: JobCase,
        incident: SingleJson,
        signals_in_case: int,
        total_signals: int,
    ) -> None:
        case_id = int(job_case.case_detail.id_)
        incident_ms = _incident_updated_ms(incident)
        last_ms = self._insight_ms_by_case.pop(str(case_id), None)
        if last_ms is None:
            last_ms = self._insight_watermark_ms(case_id)
        if not should_write_incident_insight(incident_ms, last_ms):
            self.logger.info(
                f"Vega insight on case {case_id} already current "
                f"(incident_ms={incident_ms}, last_ms={last_ms}); skipping."
            )
            return
        if last_ms > 0 and incident_ms > 0 and incident_ms < last_ms:
            self.logger.info(
                f"Resetting stale insight watermark on case {case_id} "
                f"(incident_ms={incident_ms} < last_ms={last_ms})."
            )
        insight = build_incident_insight(
            incident,
            signals_in_case=signals_in_case,
            total_signals=total_signals,
            alert_records=self._top_signal_records,
        )
        alerts = list(job_case.case_detail.alerts or [])
        # Pin to one alert — None fans the insight out under every alert on the case.
        alert_identifier = getattr(alerts[0], "identifier", None) if alerts else None
        try:
            self.soar_job.create_case_insight_internal(
                str(case_id),
                alert_identifier,
                constants.INTEGRATION_NAME,
                _INSIGHT_TITLE,
                insight,
                "",
                InsightSeverity.INFO,
                InsightType.General,
            )
            self._mark_insight_watermark(case_id, incident_ms)
            self.logger.info(f"Wrote Vega insight on case {case_id} (incident_ms={incident_ms}).")
        except Exception as exc:
            self.logger.warn(f"Unable to write insight on case {case_id}: {exc}")

    def is_alert_and_product_closed(self, job_case: JobCase, product: Any) -> bool:
        return False

    def _is_severity_sync_enabled(self) -> bool:
        """Respect the Severity (Bidirectional) job checkbox (default on)."""
        return bool(getattr(self.params, constants.SEVERITY_BIDIRECTIONAL_PARAM_ATTR, True))

    def _is_assignee_sync_enabled(self) -> bool:
        return bool(getattr(self.params, constants.ASSIGNEE_BIDIRECTIONAL_PARAM_ATTR, True))

    def _is_comments_sync_enabled(self) -> bool:
        return bool(getattr(self.params, constants.COMMENTS_BIDIRECTIONAL_PARAM_ATTR, True))

    def _is_status_sync_enabled(self) -> bool:
        return bool(getattr(self.params, constants.STATUS_BIDIRECTIONAL_PARAM_ATTR, True))

    def _is_labels_sync_enabled(self) -> bool:
        return bool(getattr(self.params, constants.LABELS_BIDIRECTIONAL_PARAM_ATTR, True))

    def sync_labels(self, job_case: JobCase) -> None:
        """Case tags ↔ Vega incident labels; removals are found against the last synced set."""
        if not self.manager or not self._is_labels_sync_enabled() or job_case.case_detail.is_closed:
            return
        if not is_incident_case_for_priority(str(job_case.case_detail.name or "")):
            return
        incident, incident_id = self._resolve_case_incident(job_case)
        graphql_id = str((incident or {}).get("id") or incident_id).strip()
        if not incident or not graphql_id:
            return
        case_id = int(job_case.case_detail.id_)
        vega_ids: dict[str, str] = {}
        vega_names: list[str] = []
        for item in incident.get("labels") or []:
            name = str((item or {}).get("name") or "").strip() if isinstance(item, dict) else ""
            if name:
                vega_names.append(name)
                vega_ids.setdefault(name.casefold(), str(item.get("id") or ""))
        previous = parse_baseline(
            self.soar_job.get_context_property(
                context_type=1,
                identifier=str(case_id),
                property_key=constants.CASE_LABELS_SYNCED_CONTEXT_KEY,
            )
        )
        plan = plan_label_sync(vega_names, self._case_tag_names(job_case), previous)
        failed: list[str] = []

        if plan.add_to_secops:
            try:
                add_tags_to_case_in_bulk(self.soar_job, [case_id], plan.add_to_secops)
                self.logger.info(f"Vega labels → case {case_id} tags: {', '.join(plan.add_to_secops)}.")
            except Exception as exc:
                self.logger.warn(f"Unable to add Vega label tags on case {case_id}: {exc}")
                failed.extend(plan.add_to_secops)
        for tag in plan.remove_from_secops:
            try:
                remove_case_tag(chronicle_soar=self.soar_job, case_id=case_id, tag=tag)
                self.logger.info(f"Removed tag {tag!r} on case {case_id} (label removed in Vega).")
            except Exception as exc:
                self.logger.warn(f"Unable to remove tag {tag!r} on case {case_id}: {exc}")
                failed.append(tag)
        if plan.add_to_vega:
            failed.extend(self._attach_vega_labels(graphql_id, plan.add_to_vega))
        label_ids = [vega_ids[name.casefold()] for name in plan.remove_from_vega if vega_ids.get(name.casefold())]
        if label_ids:
            try:
                self.manager.modify_incident_labels(graphql_id, label_ids, "REMOVE")
                self.logger.info(
                    f"Removed Vega label(s) on incident {graphql_id} (tag removed in SecOps): "
                    f"{', '.join(plan.remove_from_vega)}."
                )
            except Exception as exc:
                self.logger.warn(f"Unable to remove Vega labels on incident {graphql_id}: {exc}")
                failed.extend(plan.remove_from_vega)

        baseline = next_baseline(plan, previous, failed)
        if previous is not None and {n.casefold() for n in baseline} == {n.casefold() for n in previous}:
            return
        try:
            self.soar_job.set_context_property(
                context_type=1,
                identifier=str(case_id),
                property_key=constants.CASE_LABELS_SYNCED_CONTEXT_KEY,
                property_value=json.dumps(baseline),
            )
        except Exception as exc:
            self.logger.warn(f"Unable to store synced labels on case {case_id}: {exc}")

    def _attach_vega_labels(self, graphql_id: str, names: list[str]) -> list[str]:
        """Attach labels by name (creating missing ones); returns the names that failed."""
        failed: list[str] = []
        label_ids: list[str] = []
        for name in names:
            try:
                label_ids.append(self._vega_label_id(name))
            except Exception as exc:
                self.logger.warn(f"Unable to find or create Vega label {name!r}: {exc}")
                failed.append(name)
        if not label_ids:
            return failed
        try:
            self.manager.modify_incident_labels(graphql_id, label_ids, "ATTACH")
            self.logger.info(f"Case tags → Vega incident {graphql_id} labels: {', '.join(names)}.")
        except Exception as exc:
            self.logger.warn(f"Unable to attach Vega labels on incident {graphql_id}: {exc}")
            return list(names)
        return failed

    def _vega_label_id(self, name: str) -> str:
        """Org label id by name (case-insensitive); creates it in the "Google SecOps" category if missing."""
        if self._vega_label_ids is None:
            self._vega_label_ids = {
                str(row.get("name") or "").strip().casefold(): str(row.get("id") or "")
                for row in self.manager.list_labels()
            }
        key = name.casefold()
        if not self._vega_label_ids.get(key):
            created = self.manager.create_label(name, constants.LABEL_SYNC_COLOR, self._label_sync_category_id())
            if not created.get("id"):
                raise VegaValidationException(f"createLabelPublic returned no id for {name!r}.")
            self._vega_label_ids[key] = str(created["id"])
            self.logger.info(f"Created Vega label {name!r} in category {constants.LABEL_SYNC_CATEGORY_NAME!r}.")
        return self._vega_label_ids[key]

    def _label_sync_category_id(self) -> str:
        if self._label_category_id is None:
            wanted = constants.LABEL_SYNC_CATEGORY_NAME.casefold()
            row = next(
                (r for r in self.manager.list_label_categories() if str(r.get("name") or "").strip().casefold() == wanted),
                None,
            ) or self.manager.create_label_category(constants.LABEL_SYNC_CATEGORY_NAME)
            if not row.get("id"):
                raise VegaValidationException("createLabelCategoryPublic returned no id.")
            self._label_category_id = str(row["id"])
        return self._label_category_id

    def _resolve_case_incident(self, job_case: JobCase) -> tuple[SingleJson, str]:
        """Return (incident, incident_id) from cache or a targeted fetch."""
        case_id = str(job_case.case_detail.id_)
        if case_id in self._case_vega_cache:
            cached = self._case_vega_cache[case_id] or {}
            incident: SingleJson = cached.get("incident") or {}
            incident_id = str(cached.get("incident_id") or "")
            if incident and not incident_id:
                incident_id = str(
                    incident.get("id")
                    or incident.get("vegaUniqueIncidentId")
                    or incident.get("incidentId")
                    or ""
                ).strip()
            return incident, incident_id
        if not self.manager:
            return {}, ""
        incident_ids = self._extract_product_ids_from_case(job_case)
        if incident_ids:
            try:
                fetched = self.manager.get_incidents_by_ids(incident_ids)
            except Exception as exc:
                self.logger.warn(f"Unable to fetch Vega incident for case {case_id}: {exc}")
                fetched = {}
            for candidate in incident_ids:
                incident = fetched.get(str(candidate)) or {}
                if incident:
                    self._store_incident(incident)
                    self._case_vega_cache[case_id] = {"incident": incident, "incident_id": str(candidate)}
                    return incident, str(candidate)
        self._case_vega_cache[case_id] = {"incident": {}, "incident_id": ""}
        return {}, ""

    def _is_case_comments_seeded(self, case_id: int | str) -> bool:
        return self._is_case_context_flag(case_id, constants.CASE_COMMENTS_SEEDED_CONTEXT_KEY)

    def _mark_case_comments_seeded(self, case_id: int | str) -> None:
        self._mark_case_context_flag(case_id, constants.CASE_COMMENTS_SEEDED_CONTEXT_KEY, label="comments")

    def sync_comments(self, job_case: JobCase) -> None:
        """First touch: seed Vega comments onto the case. Later: bi-di only if checkbox on."""
        if not self.manager:
            return
        if job_case.case_detail.is_closed:
            return
        if not is_incident_case_for_priority(str(job_case.case_detail.name or "")):
            return
        incident, incident_id = self._resolve_case_incident(job_case)
        if not incident:
            return
        graphql_id = str(incident.get("id") or incident_id).strip()
        if not graphql_id:
            return
        case_id = int(job_case.case_detail.id_)
        # Case wall comments require alert_identifier=None (alert id → alert wall only).
        case_comments = [row for row in (job_case.case_comments or []) if isinstance(row, dict)]
        vega_comments = [row for row in (incident.get("comments") or []) if isinstance(row, dict)]
        case_fps = {comment_fingerprint(str(row.get("comment") or "")) for row in case_comments}
        vega_fps = {comment_fingerprint(str(row.get("text") or "")) for row in vega_comments}
        seeded = self._is_case_comments_seeded(case_id)

        # Initial run / first touch: populate existing Vega comments onto the case only.
        if not seeded:
            for body in iter_vega_comments_to_case(
                vega_comments,
                case_fingerprints=case_fps,
                last_run_ms=0,
                include_all=True,
            ):
                try:
                    self.soar_job.add_comment(
                        case_id=case_id,
                        comment=body,
                        alert_identifier=None,
                    )
                    case_fps.add(comment_fingerprint(body))
                    self.logger.info(f"Populated Vega comment → SecOps case {case_id}.")
                except Exception as exc:
                    self.logger.warn(f"Unable to add Vega comment on case {case_id}: {exc}")
            self._mark_case_comments_seeded(case_id)
            return

        # Later runs: both directions only when Comments (Bidirectional) is on.
        if not self._is_comments_sync_enabled():
            return

        for body in iter_vega_comments_to_case(
            vega_comments,
            case_fingerprints=case_fps,
            last_run_ms=int(self.last_run_time or 0),
        ):
            try:
                self.soar_job.add_comment(
                    case_id=case_id,
                    comment=body,
                    alert_identifier=None,
                )
                case_fps.add(comment_fingerprint(body))
                self.logger.info(f"Synced Vega comment → SecOps case {case_id}.")
            except Exception as exc:
                self.logger.warn(f"Unable to add Vega comment on case {case_id}: {exc}")

        for body in iter_case_comments_to_vega(case_comments, vega_fingerprints=vega_fps):
            try:
                self.manager.update_incidents({"incidentIds": [graphql_id], "comment": body})
                vega_fps.add(comment_fingerprint(body))
                self.logger.info(f"Synced SecOps comment → Vega incident {graphql_id}.")
            except Exception as exc:
                self.logger.warn(f"Unable to add SecOps comment on Vega incident {graphql_id}: {exc}")

    def sync_severity(self, job_case: JobCase) -> None:
        """First-touch populate case priority from Vega; later runs only when Severity (Bidirectional) is on."""
        if not self.manager:
            return
        if job_case.case_detail.is_closed:
            self.logger.info(f"Skipping severity sync on closed case {job_case.case_detail.id_}.")
            return
        if is_incident_case_for_priority(str(job_case.case_detail.name or "")):
            self._sync_case_incident_severity(job_case, bidirectional=self._is_severity_sync_enabled())

    def sync_assignee(self, job_case: JobCase) -> None:
        """Assignee sync (first-touch populate and later bi-di) only when Assignee (Bidirectional) is on."""
        if not self.manager:
            return
        if not self._is_assignee_sync_enabled():
            return
        if job_case.case_detail.is_closed:
            return
        if not is_incident_case_for_priority(str(job_case.case_detail.name or "")):
            return
        self._sync_case_incident_assignee(
            job_case,
            bidirectional=self._is_assignee_sync_enabled(),
        )

    def sync_status(self, job_case: JobCase) -> None:
        """Case ↔ Vega status after watermark only; no lookback/first-touch seed."""
        case_id = str(job_case.case_detail.id_)
        try:
            if not self.manager or not self._is_status_sync_enabled():
                return
            if not is_incident_case_for_priority(str(job_case.case_detail.name or "")):
                return
            self._sync_case_incident_status(job_case)
        finally:
            # Last custom sync step for this case — drop the preload cache entry.
            self._case_vega_cache.pop(case_id, None)

    def _is_case_context_flag(self, case_id: int | str, key: str) -> bool:
        raw = self.soar_job.get_context_property(
            context_type=1,
            identifier=str(case_id),
            property_key=key,
        )
        return str(raw or "").strip() in {"1", "true", "True"}

    def _mark_case_context_flag(self, case_id: int | str, key: str, *, label: str) -> None:
        try:
            self.soar_job.set_context_property(
                context_type=1,
                identifier=str(case_id),
                property_key=key,
                property_value="1",
            )
        except Exception as exc:
            self.logger.warn(f"Unable to mark case {case_id} {label} as seeded: {exc}")

    def _clear_case_context_flag(self, case_id: int | str, key: str, *, label: str) -> None:
        try:
            self.soar_job.set_context_property(
                context_type=1,
                identifier=str(case_id),
                property_key=key,
                property_value="0",
            )
        except Exception as exc:
            self.logger.warn(f"Unable to clear case {case_id} {label} flag: {exc}")

    def _is_case_priority_seeded(self, case_id: int | str) -> bool:
        return self._is_case_context_flag(case_id, constants.CASE_PRIORITY_SEEDED_CONTEXT_KEY)

    def _mark_case_priority_seeded(self, case_id: int | str) -> None:
        self._mark_case_context_flag(case_id, constants.CASE_PRIORITY_SEEDED_CONTEXT_KEY, label="priority")

    def _is_case_assignee_seeded(self, case_id: int | str) -> bool:
        return self._is_case_context_flag(case_id, constants.CASE_ASSIGNEE_SEEDED_CONTEXT_KEY)

    def _mark_case_assignee_seeded(self, case_id: int | str) -> None:
        self._mark_case_context_flag(case_id, constants.CASE_ASSIGNEE_SEEDED_CONTEXT_KEY, label="assignee")

    def _is_case_status_seeded(self, case_id: int | str) -> bool:
        return self._is_case_context_flag(case_id, constants.CASE_STATUS_SEEDED_CONTEXT_KEY)

    def _mark_case_status_seeded(self, case_id: int | str) -> None:
        self._mark_case_context_flag(case_id, constants.CASE_STATUS_SEEDED_CONTEXT_KEY, label="status")

    def _is_case_status_closed_from_secops(self, case_id: int | str) -> bool:
        return self._is_case_context_flag(case_id, constants.CASE_STATUS_CLOSED_FROM_SECOPS_CONTEXT_KEY)

    def _mark_case_status_closed_from_secops(self, case_id: int | str) -> None:
        self._mark_case_context_flag(
            case_id,
            constants.CASE_STATUS_CLOSED_FROM_SECOPS_CONTEXT_KEY,
            label="status closed-from-SecOps",
        )

    def _clear_case_status_closed_from_secops(self, case_id: int | str) -> None:
        self._clear_case_context_flag(
            case_id,
            constants.CASE_STATUS_CLOSED_FROM_SECOPS_CONTEXT_KEY,
            label="status closed-from-SecOps",
        )

    def _reopen_case_in_secops(self, case_id: int | str) -> None:
        # Legacy bulk reopen requires casesIds + reopenComment (bare [id] → 400).
        url = f"{self.soar_job.API_ROOT}/external/v1/cases/ExecuteBulkReopenCase"
        response = self.soar_job.session.post(
            url,
            json={
                "casesIds": [int(case_id)],
                "reopenComment": constants.STATUS_REOPEN_COMMENT_VEGA,
            },
        )
        response.raise_for_status()

    def _get_vega_close_reason_mapping(self) -> dict[str, str]:
        if self._vega_close_reason_mapping is not None:
            return self._vega_close_reason_mapping
        raw = getattr(self.params, constants.VEGA_CLOSE_REASON_MAPPING_PARAM_ATTR, None)
        if raw is None:
            raw = constants.DEFAULT_VEGA_CLOSE_REASON_MAPPING_JSON
        mapping, err = parse_vega_close_reason_mapping(raw if isinstance(raw, str) else str(raw or ""))
        if err:
            self.logger.warn(f"Vega Close Reason Mapping {err}; using defaults.")
        self._vega_close_reason_mapping = mapping
        return mapping

    def _close_case_from_vega(
        self, job_case: JobCase, incident: SingleJson | None = None
    ) -> tuple[str, str]:
        """Close SecOps case from Vega; return ``(reason, root_cause)`` used."""
        case_id = job_case.case_detail.id_
        alerts = list(job_case.case_detail.alerts or [])
        alert_identifier = str(getattr(alerts[0], "identifier", None) or "") if alerts else None
        verdict = str((incident or {}).get("verdict") or "").strip()
        reason, root_cause = map_vega_verdict_to_secops_close(
            verdict,
            self._get_vega_close_reason_mapping(),
        )
        self.soar_job.close_case(
            root_cause=root_cause,
            comment=constants.STATUS_CLOSE_COMMENT,
            reason=reason,
            case_id=case_id,
            alert_identifier=alert_identifier,
        )
        return reason, root_cause

    def _secops_closure_fields(self, job_case: JobCase) -> tuple[str, str, str]:
        """Return (reason, root_cause, close_comment) for a closed SecOps case."""
        reason = str(getattr(job_case.case_detail, "close_reason", None) or "").strip()
        root_cause = str(getattr(job_case.case_detail, "root_cause", None) or "").strip()
        comment = ""
        case_id = job_case.case_detail.id_
        try:
            details = self.soar_job.get_case_closure_details([str(case_id)]) or []
        except Exception as exc:
            self.logger.warn(f"Unable to fetch closure details for case {case_id}: {exc}")
            details = []
        if details and isinstance(details[0], dict):
            row = details[0]
            reason = reason or str(row.get("reason") or row.get("closeReason") or "").strip()
            root_cause = root_cause or str(row.get("rootCause") or row.get("root_cause") or "").strip()
            comment = str(row.get("comment") or row.get("closingComment") or "").strip()
        if not comment:
            try:
                comment = str(get_case_close_comment(self.soar_job, case_id) or "").strip()
            except Exception as exc:
                self.logger.warn(f"Unable to fetch close comment for case {case_id}: {exc}")
        return reason, root_cause, comment

    def _sync_case_incident_status(self, job_case: JobCase) -> None:
        """Case open/closed ↔ Vega userStatus only when updates are after last_run watermark."""
        incident, incident_id = self._resolve_case_incident(job_case)
        if not incident:
            return
        user_status = normalize_vega_user_status(str(incident.get("userStatus") or ""))
        if not user_status:
            return
        if not (vega_user_status_means_closed(user_status) or vega_user_status_means_open(user_status)):
            self.logger.warn(
                f"Skipping status sync for case {job_case.case_detail.id_}: "
                f"unknown Vega userStatus {user_status!r}."
            )
            return
        vega_closed = vega_user_status_means_closed(user_status)
        secops_closed = bool(job_case.case_detail.is_closed)
        case_id = int(job_case.case_detail.id_)
        seeded = self._is_case_status_seeded(case_id)
        direction = status_sync_direction(
            seeded=seeded,
            bidirectional=self._is_status_sync_enabled(),
            vega_closed=vega_closed,
            secops_closed=secops_closed,
            vega_updated_ms=record_updated_ms(incident),
            secops_updated_ms=int(getattr(job_case.case_detail, "modification_time_unix_time_ms", 0) or 0),
            last_run_ms=int(self.last_run_time or 0),
        )
        if not direction:
            if not seeded:
                self._mark_case_status_seeded(case_id)
            return
        graphql_id = str(incident.get("id") or incident_id).strip()
        if direction == constants.SEVERITY_SYNC_TO_SECOPS:
            try:
                if vega_closed and not secops_closed:
                    if should_suppress_vega_to_secops_close(
                        closed_from_secops=self._is_case_status_closed_from_secops(case_id)
                    ):
                        self.logger.info(
                            f"Skipping Vega→SecOps close for case {case_id}: "
                            "SecOps already pushed this resolve to Vega."
                        )
                        return
                    reason, _root = self._close_case_from_vega(job_case, incident)
                    if not seeded:
                        self._mark_case_status_seeded(case_id)
                    self.logger.info(
                        f"Closed SecOps case {case_id} from Vega incident {incident_id} "
                        f"reason={reason!r} comment={constants.STATUS_CLOSE_COMMENT!r}."
                    )
                elif not vega_closed and secops_closed:
                    self._reopen_case_in_secops(case_id)
                    self._clear_case_status_closed_from_secops(case_id)
                    self.logger.info(
                        f"Reopened SecOps case {case_id} from Vega incident "
                        f"{incident_id} userStatus {user_status}."
                    )
            except Exception as exc:
                self.logger.warn(f"Unable to sync Vega status → SecOps case {case_id}: {exc}")
            return
        if direction == constants.SEVERITY_SYNC_TO_VEGA:
            if not graphql_id:
                return
            target = secops_status_to_vega_user_status(case_closed=secops_closed)
            payload: SingleJson = {
                "incidentIds": [graphql_id],
                "userStatus": to_graphql_enum(target),
            }
            if secops_closed:
                reason, root_cause, close_comment = self._secops_closure_fields(job_case)
                payload["comment"] = format_secops_closure_for_vega(
                    reason=reason,
                    root_cause=root_cause,
                    comment=close_comment,
                )
                mapped = map_secops_close_reason_to_vega(reason)
                if mapped:
                    verdict, verdict_reasoning = mapped
                    payload["verdict"] = {"value": verdict, "reasoning": verdict_reasoning}
                else:
                    self.logger.info(
                        f"No Vega verdict map for SecOps close reason {reason!r} "
                        f"on case {case_id}; resolving without verdict."
                    )
            else:
                payload["comment"] = constants.STATUS_REOPEN_COMMENT_SECOPS
            try:
                self.manager.update_incidents(payload)
                if secops_closed:
                    self._mark_case_status_closed_from_secops(case_id)
                else:
                    self._clear_case_status_closed_from_secops(case_id)
                verdict_note = ""
                if isinstance(payload.get("verdict"), dict):
                    verdict_note = f" verdict={payload['verdict'].get('value')}"
                self.logger.info(
                    f"Synced SecOps case {case_id} "
                    f"{'closed' if secops_closed else 'open'} → "
                    f"Vega incident {graphql_id} userStatus {target}{verdict_note}."
                )
            except Exception as exc:
                self.logger.warn(f"Unable to sync SecOps status → Vega incident {graphql_id}: {exc}")

    def _secops_case_assignee_email(self, job_case: JobCase) -> str:
        try:
            user = self.get_secops_assignee(job_case)
        except Exception as exc:
            self.logger.warn(f"Unable to resolve SecOps assignee for case {job_case.case_detail.id_}: {exc}")
            return ""
        if not user:
            return ""
        raw = getattr(user, "raw_data", None)
        if isinstance(raw, dict):
            return str(raw.get("email") or raw.get("userName") or "").strip()
        if isinstance(user, dict):
            return str(user.get("email") or user.get("userName") or "").strip()
        return str(getattr(user, "email", None) or "").strip()

    def _find_secops_user_by_email(self, email: str) -> SingleJson | None:
        target = normalize_assignee_key(email)
        if not target:
            return None
        if not self._secops_user_list:
            try:
                self._secops_user_list = [
                    user.raw_data for user in get_users_profile_cards_with_pagination(self.soar_job)
                ]
            except Exception as exc:
                self.logger.warn(f"Unable to load SecOps users for assignee sync: {exc}")
                self._secops_user_list = []
        for user in self._secops_user_list or []:
            if not isinstance(user, dict):
                continue
            candidates = (
                user.get("email"),
                user.get("userName"),
                user.get("userEmail"),
            )
            if any(normalize_assignee_key(item) == target for item in candidates):
                return user
        return None

    def _sync_case_incident_assignee(self, job_case: JobCase, *, bidirectional: bool) -> None:
        """Case assignee ↔ Vega incident single assignee.email — never alert assignees."""
        incident, incident_id = self._resolve_case_incident(job_case)
        if not incident:
            return
        vega_email = vega_single_assignee_email(incident)
        secops_email = self._secops_case_assignee_email(job_case)
        if not vega_email and not secops_email:
            return
        case_id = int(job_case.case_detail.id_)
        seeded = self._is_case_assignee_seeded(case_id)
        if (
            vega_email
            and secops_email
            and normalize_assignee_key(vega_email) == normalize_assignee_key(secops_email)
        ):
            if not seeded:
                self._mark_case_assignee_seeded(case_id)
                self.logger.info(
                    f"Case {case_id} assignee already matches Vega incident "
                    f"{incident_id} ({vega_email}); marked seeded."
                )
            return
        direction = assignee_sync_direction(
            seeded=seeded,
            bidirectional=bidirectional,
            vega_email=vega_email,
            secops_email=secops_email,
            vega_updated_ms=record_updated_ms(incident),
            secops_updated_ms=int(getattr(job_case.case_detail, "modification_time_unix_time_ms", 0) or 0),
        )
        if not direction:
            return
        alerts = list(job_case.case_detail.alerts or [])
        alert_identifier = str(getattr(alerts[0], "identifier", None) or "") if alerts else ""
        if direction == constants.SEVERITY_SYNC_TO_SECOPS:
            if not vega_email:
                return
            user = self._find_secops_user_by_email(vega_email)
            if not user:
                self.logger.warn(
                    f"No SecOps user matched Vega assignee email {vega_email} for case {case_id}."
                )
                return
            display_name = str(
                user.get("displayName") or user.get("userFullName") or user.get("email") or ""
            ).strip()
            if not display_name:
                return
            try:
                self.sync_assignee_to_case(alert_identifier, str(case_id), display_name)
                self._mark_case_assignee_seeded(case_id)
                self.logger.info(
                    f"Populated SecOps case {case_id} assignee {display_name} "
                    f"from Vega incident {incident_id}."
                )
            except Exception as exc:
                self.logger.warn(f"Unable to set SecOps assignee on case {case_id}: {exc}")
        elif direction == constants.SEVERITY_SYNC_TO_VEGA:
            graphql_id = str(incident.get("id") or incident_id).strip()
            if not graphql_id or not secops_email:
                return
            try:
                self.manager.update_incidents(
                    {"incidentIds": [graphql_id], "assigneeEmails": [secops_email]}
                )
                self._mark_case_assignee_seeded(case_id)
                self.logger.info(
                    f"Synced SecOps case {case_id} assignee → "
                    f"Vega incident {graphql_id} ({secops_email})."
                )
            except Exception as exc:
                self.logger.warn(f"Unable to set Vega assignee on incident {graphql_id}: {exc}")

    def _sync_case_incident_severity(self, job_case: JobCase, *, bidirectional: bool) -> None:
        """Map Vega incident severity to case priority — never fan out to alerts.

        First touch per case always populates SecOps from Vega (never SecOps → Vega).
        Later runs: newer-wins bidirectional only when enabled; checkbox off stops after seed.
        """
        incident, incident_id = self._resolve_case_incident(job_case)
        if not incident:
            return
        vega_severity = str(incident.get("severity") or "").strip().upper()
        secops_severity = priority_to_severity(getattr(job_case.case_detail, "priority", None))
        if not vega_severity:
            return
        case_id = int(job_case.case_detail.id_)
        seeded = self._is_case_priority_seeded(case_id)
        already_aligned = bool(secops_severity and vega_severity == secops_severity)
        if already_aligned:
            if not seeded:
                self._mark_case_priority_seeded(case_id)
                self.logger.info(
                    f"Case {case_id} priority already matches Vega incident "
                    f"{incident_id} severity {vega_severity}; marked seeded."
                )
            return
        direction = case_priority_sync_direction(
            seeded=seeded,
            bidirectional=bidirectional,
            vega_severity=vega_severity,
            secops_severity=secops_severity,
            vega_updated_ms=record_updated_ms(incident),
            secops_updated_ms=int(getattr(job_case.case_detail, "modification_time_unix_time_ms", 0) or 0),
        )
        if not direction:
            return
        alerts = list(job_case.case_detail.alerts or [])
        alert_identifier = str(getattr(alerts[0], "identifier", None) or "") if alerts else ""
        if direction == constants.SEVERITY_SYNC_TO_SECOPS:
            priority = severity_to_priority(vega_severity)
            if priority is None:
                return
            try:
                self.soar_job.change_case_priority(
                    case_id=str(case_id),
                    priority=priority,
                    alert_identifier=alert_identifier,
                )
                self._mark_case_priority_seeded(case_id)
                self.logger.info(
                    f"Populated SecOps case {case_id} priority {priority} "
                    f"from Vega incident {incident_id} severity {vega_severity}."
                )
            except Exception as exc:
                self.logger.warn(f"Unable to set SecOps case priority for {case_id}: {exc}")
        elif direction == constants.SEVERITY_SYNC_TO_VEGA:
            graphql_id = str(incident.get("id") or incident_id).strip()
            if not graphql_id or not secops_severity:
                return
            try:
                self.manager.update_incidents({"incidentIds": [graphql_id], "severity": secops_severity})
                self.logger.info(
                    f"Synced SecOps case {case_id} priority → "
                    f"Vega incident {graphql_id} severity {secops_severity}."
                )
            except Exception as exc:
                self.logger.warn(f"Unable to set Vega incident severity for {graphql_id}: {exc}")


def main() -> None:
    SyncAlerts().start()


if __name__ == "__main__":
    main()
