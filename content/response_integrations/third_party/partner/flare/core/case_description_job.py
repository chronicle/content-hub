"""Shared BaseSyncJob for Flare case-description updates.

Job scripts are packaged as flat modules on SecOps, so discovery/orchestration
lives here (and in ``case_description.py`` for description text builders) rather
than inside the job module itself.
"""

from __future__ import annotations

import json
from typing import Any

from soar_sdk.SiemplifyUtils import unix_now
from TIPCommon.base.job.base_sync_job import BaseSyncJob
from TIPCommon.base.job.job_case import JobCase
from TIPCommon.rest.custom_types import HttpMethod
from TIPCommon.rest.soar_api import change_case_description, validate_response
from TIPCommon.rest.soar_platform_clients.api_client_factory import get_soar_client
from TIPCommon.rest.soar_platform_clients.one_platform_soar_api import OnePlatformSoarApi

from .case_description import (
    build_case_description,
    flatten_event_card_fields,
    is_grouped_case,
)
from .description_watermark import (
    compute_frontier,
    prune_patched_state,
)
from .Remediator import _iter_alert_events, _iter_case_alerts

_ALERT_RULE_FIELD_KEYS = (
    "alert_id",
    "alert_name",
    "alert_channel_id",
    "alert_channel_name",
    "alert_channel_type",
    "search_types",
    "risks",
)


def _alert_rule_fields_from_alert(alert: Any) -> dict[str, Any]:
    """Pull Flare alert-rule fields from an alert card / AlertInfo-shaped object."""
    if alert is None:
        return {}
    if not isinstance(alert, dict):
        payload: dict[str, Any] = {}
        for key in _ALERT_RULE_FIELD_KEYS:
            value = getattr(alert, key, None)
            if value not in (None, ""):
                payload[key] = value
        metadata = getattr(alert, "alert_metadata", None) or getattr(
            alert, "alertMetadata", None
        )
        if isinstance(metadata, dict):
            for key in _ALERT_RULE_FIELD_KEYS:
                if key not in payload and metadata.get(key) not in (None, ""):
                    payload[key] = metadata.get(key)
        return payload

    payload = {}
    for key in _ALERT_RULE_FIELD_KEYS:
        if alert.get(key) not in (None, ""):
            payload[key] = alert.get(key)
    metadata = alert.get("alert_metadata") or alert.get("alertMetadata") or {}
    if isinstance(metadata, dict):
        for key in _ALERT_RULE_FIELD_KEYS:
            if key not in payload and metadata.get(key) not in (None, ""):
                payload[key] = metadata.get(key)
    return payload


def _enrich_event_fields_with_alert_rules(
    event_fields: list[dict[str, Any]],
    alerts: list[Any],
) -> list[dict[str, Any]]:
    """Attach per-alert Flare rule stamps onto event field maps when missing."""
    if not event_fields:
        return event_fields
    rule_maps = [
        rules for rules in (_alert_rule_fields_from_alert(alert) for alert in alerts) if rules
    ]
    if not rule_maps:
        return event_fields

    enriched: list[dict[str, Any]] = []
    for index, fields in enumerate(event_fields):
        if not isinstance(fields, dict):
            continue
        merged = dict(fields)
        # Prefer matching alert by index; otherwise merge all rule maps later via
        # merge_fields_for_grouped.
        rule = rule_maps[index] if index < len(rule_maps) else {}
        for key, value in rule.items():
            if merged.get(key) in (None, "") and value not in (None, ""):
                merged[key] = value
        # If this event still has no alert_id, copy from any available rule map.
        if merged.get("alert_id") in (None, ""):
            for rule in rule_maps:
                if rule.get("alert_id") not in (None, ""):
                    for key, value in rule.items():
                        if merged.get(key) in (None, "") and value not in (None, ""):
                            merged[key] = value
                    break
        enriched.append(merged)

    # Ensure every distinct Flare alert rule appears at least once for grouping merge.
    seen_ids = {
        str(fields.get("alert_id")).strip()
        for fields in enriched
        if fields.get("alert_id") not in (None, "")
    }
    for rule in rule_maps:
        alert_id = str(rule.get("alert_id") or "").strip()
        if not alert_id or alert_id in seen_ids:
            continue
        enriched.append(dict(rule))
        seen_ids.add(alert_id)
    return enriched


class CaseDescriptionSyncJob(BaseSyncJob[Any]):
    """Common description sync; subclasses define discovery matching."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._descriptions_changed = 0
        self._descriptions_unchanged = 0
        self._descriptions_failed = 0
        self._descriptions_deferred = 0
        # case_id -> updateTime for PATCH failures (frontier cap).
        self._failed_case_update_ms: dict[str, int] = {}
        # Populated by discovery jobs: examined / deferred (case_id, updateTime).
        self._examined_case_update_ms: list[tuple[str, int]] = []
        self._deferred_case_update_ms: list[tuple[str, int]] = []
        # case_id -> patched_at_ms (our description PATCH time).
        self._patched_case_ms: dict[str, int] = {}

    def _patched_context_key(self) -> str:
        return f"{self.context_identifier}_patched"

    def _load_patched_state(self) -> dict[str, int]:
        raw = self.soar_job.get_job_context_property(
            self.name_id,
            self._patched_context_key(),
        )
        if not raw:
            return {}
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError, json.JSONDecodeError):
            return {}
        if not isinstance(payload, dict):
            return {}
        cleaned: dict[str, int] = {}
        for case_id, patched_at in payload.items():
            try:
                cleaned[str(case_id)] = int(patched_at)
            except (TypeError, ValueError):
                continue
        return cleaned

    def _persist_patched_state(self) -> None:
        now_ms = int(getattr(self, "_cached_unix_now", 0) or 0) or int(unix_now())
        pruned = prune_patched_state(self._patched_case_ms, now_ms)
        self._patched_case_ms = pruned
        self.soar_job.set_job_context_property(
            identifier=self.name_id,
            property_key=self._patched_context_key(),
            property_value=json.dumps(pruned),
        )

    def _case_update_ms(self, job_case: JobCase) -> int:
        case_id = str(job_case.case_detail.id_)
        candidate = int(
            (getattr(self, "_candidate_update_ms", {}) or {}).get(case_id, 0) or 0
        )
        modification = int(getattr(job_case, "modification_time", 0) or 0)
        detail_mod = int(
            getattr(job_case.case_detail, "modification_time_unix_time_ms", 0) or 0
        )
        return max(candidate, modification, detail_mod)

    def _mark_patched(self, case_id: str | int) -> None:
        now_ms = int(getattr(self, "_cached_unix_now", 0) or 0) or int(unix_now())
        self._patched_case_ms[str(case_id)] = now_ms

    def _init_api_clients(self) -> None:
        return None

    def _perform_job(self) -> None:
        try:
            self._patched_case_ms = self._load_patched_state()
        except Exception as exc:
            self.logger.warn(f"Unable to load patched-case state: {exc}")
            self._patched_case_ms = {}
        super()._perform_job()

    def _case_matches(self, job_case: JobCase) -> bool:
        raise NotImplementedError

    def _product_ids(self, job_case: JobCase) -> list[str]:
        raise NotImplementedError

    def _extract_product_ids_from_case(self, job_case: JobCase) -> list[str]:
        return self._product_ids(job_case)

    def map_product_data_to_case(self, job_case: JobCase) -> None:
        if not self._case_matches(job_case):
            return
        if getattr(job_case.case_detail, "is_closed", False):
            self.logger.info(
                f"Skipping description on closed case {job_case.case_detail.id_}."
            )
            return

        case_detail = job_case.case_detail
        case_id = int(case_detail.id_)
        alerts = list(case_detail.alerts or [])
        event_fields = _enrich_event_fields_with_alert_rules(
            self._collect_event_fields(job_case),
            alerts,
        )
        if not event_fields:
            self.logger.warn(
                f"Case {case_id}: no event fields available; skipping description update."
            )
            return

        alert_count = len(alerts) or int(getattr(case_detail, "alert_count", 0) or 0)
        grouped = is_grouped_case(job_case)
        fallback_title = ""
        if alerts:
            fallback_title = str(
                getattr(alerts[0], "title", None)
                or getattr(alerts[0], "name", None)
                or ""
            )

        description = build_case_description(
            grouped=grouped,
            alert_count=alert_count or (2 if grouped else 1),
            event_fields=event_fields,
            fallback_title=fallback_title,
        ).strip()
        if not description:
            return

        current = str(getattr(case_detail, "description", None) or "").strip()
        if description == current:
            self._descriptions_unchanged += 1
            # Still record patch time so next ListCases bump can be skipped.
            self._mark_patched(case_id)
            self.logger.info(f"Case {case_id}: description already up to date.")
            return

        try:
            self._update_case_description(case_id, description)
            self._descriptions_changed += 1
            self._mark_patched(case_id)
            self._failed_case_update_ms.pop(str(case_id), None)
            layout = "grouped" if grouped else "ungrouped"
            self.logger.info(f"Updated {layout} description on case {case_id}.")
        except Exception as exc:
            self._descriptions_failed += 1
            update_ms = self._case_update_ms(job_case)
            if update_ms > 0:
                self._failed_case_update_ms[str(case_id)] = update_ms
            self.logger.warn(f"Unable to set description on case {case_id}: {exc}")

    def _finalize_job(self) -> None:
        """Cap watermark with lossless frontier (deferred + failed), then save."""
        examined = list(self._examined_case_update_ms or [])
        if not examined and self.sorted_modified_ids:
            examined = list(self.sorted_modified_ids)
        deferred = list(self._deferred_case_update_ms or [])
        failed = list(self._failed_case_update_ms.items())
        last_run = int(self.last_run_time or 0)
        frontier = compute_frontier(last_run, examined, deferred, failed)

        if self.sorted_modified_ids:
            capped = [
                (str(case_id), min(int(ts or 0), frontier))
                for case_id, ts in self.sorted_modified_ids
            ]
            capped.sort(key=lambda item: (item[1], item[0]))
            self.sorted_modified_ids = capped

        self.current_run_latest_timestamp_ms = max(
            last_run,
            frontier,
        )
        try:
            self._persist_patched_state()
        except Exception as exc:
            self.logger.warn(f"Unable to persist patched-case state: {exc}")

        super()._finalize_job()

    def _finalize(self) -> None:
        deferred = int(self._descriptions_deferred or 0)
        if not deferred and self._deferred_case_update_ms:
            deferred = len(self._deferred_case_update_ms)
        self.logger.info(
            "Case description sync summary: "
            f"{self._descriptions_changed} changed, "
            f"{self._descriptions_unchanged} already up to date, "
            f"{self._descriptions_failed} failed, "
            f"{deferred} deferred."
        )

    def _collect_event_fields(self, job_case: JobCase) -> list[dict[str, Any]]:
        case_id = int(job_case.case_detail.id_)
        fields = self._fetch_event_fields_one_platform(case_id)
        if fields:
            return fields

        case_as_dict = {
            "alerts": [
                alert.to_json() if hasattr(alert, "to_json") else alert
                for alert in (job_case.case_detail.alerts or [])
            ]
        }
        collected: list[dict[str, Any]] = []
        for alert in _iter_case_alerts(case_as_dict) or (job_case.case_detail.alerts or []):
            alert_dict = alert if isinstance(alert, dict) else (
                alert.to_json() if hasattr(alert, "to_json") else {}
            )
            if not isinstance(alert_dict, dict):
                alert_dict = {}
            nested = list(getattr(alert, "security_event_cards", None) or [])
            if not nested and isinstance(alert_dict, dict):
                nested = list(alert_dict.get("securityEventCards") or [])
            for event in nested or _iter_alert_events(alert_dict):
                flat = flatten_event_card_fields(event)
                if flat:
                    collected.append(flat)
            if not nested:
                flat = flatten_event_card_fields(alert_dict)
                if flat:
                    collected.append(flat)
        return collected

    def _fetch_event_fields_one_platform(self, case_id: int) -> list[dict[str, Any]]:
        client = get_soar_client(self.soar_job)
        if not isinstance(client, OnePlatformSoarApi):
            return []
        try:
            response = client._make_request(
                HttpMethod.GET,
                f"/cases/{case_id}/caseAlerts/-/involvedEvents:formatted",
            )
            validate_response(response, validate_json=True)
            payload = response.json()
        except Exception as exc:
            self.logger.warn(
                f"Case {case_id}: One Platform event fetch failed: {exc}"
            )
            return []

        if isinstance(payload, list):
            events = payload
        elif isinstance(payload, dict):
            events = (
                payload.get("events")
                or payload.get("securityEventCards")
                or payload.get("involvedEvents")
                or []
            )
        else:
            events = []
        return [flatten_event_card_fields(event) for event in events if event]

    def _update_case_description(self, case_id: int, description: str) -> None:
        change_case_description(self.soar_job, case_id, description)

    def is_alert_and_product_closed(self, job_case: JobCase, product: Any) -> bool:
        return False
