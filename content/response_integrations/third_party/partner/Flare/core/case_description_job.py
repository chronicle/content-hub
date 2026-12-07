"""Shared BaseSyncJob for Flare case-description updates.

Job scripts are packaged as flat modules on SecOps, so they must not import
each other — both jobs import this core helper instead.
"""

from __future__ import annotations

from typing import Any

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
from .Remediator import _iter_alert_events, _iter_case_alerts


class CaseDescriptionSyncJob(BaseSyncJob[Any]):
    """Common description sync; subclasses define discovery matching."""

    def _init_api_clients(self) -> None:
        return None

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
        event_fields = self._collect_event_fields(job_case)
        if not event_fields:
            self.logger.warn(
                f"Case {case_id}: no event fields available; skipping description update."
            )
            return

        alerts = list(case_detail.alerts or [])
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
            self.logger.info(f"Case {case_id}: description already up to date.")
            return

        try:
            self._update_case_description(case_id, description)
            layout = "grouped" if grouped else "ungrouped"
            self.logger.info(f"Updated {layout} description on case {case_id}.")
        except Exception as exc:
            self.logger.warn(f"Unable to set description on case {case_id}: {exc}")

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
