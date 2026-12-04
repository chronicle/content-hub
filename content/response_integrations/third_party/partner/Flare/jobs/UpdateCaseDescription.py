"""Update Case Description — Flare case descriptions via TIPCommon BaseSyncJob.

Follows ``Vega/JobsScrips/Sync Alerts.py``: discover cases with BaseSyncJob, then
write description with ``TIPCommon.rest.soar_api.change_case_description`` (uses
One Platform ``PATCH /cases/{id}`` when the SDK is in 1P mode).
"""

from __future__ import annotations

from typing import Any

from TIPCommon.base.job.base_sync_job import BaseSyncJob
from TIPCommon.base.job.job_case import JobCase
from TIPCommon.rest.custom_types import HttpMethod
from TIPCommon.rest.soar_api import change_case_description, validate_response
from TIPCommon.rest.soar_platform_clients.api_client_factory import get_soar_client
from TIPCommon.rest.soar_platform_clients.one_platform_soar_api import OnePlatformSoarApi

from ..core import constants
from ..core.case_description import (
    build_case_description,
    flatten_event_card_fields,
    is_flare_case,
    is_grouped_case,
    product_ids_from_flare_case,
)
from ..core.Remediator import _iter_alert_events, _iter_case_alerts


class UpdateCaseDescription(BaseSyncJob[Any]):
    """Write Flare case descriptions (ungrouped Labels vs grouped playbook layout).

    Discovery does not rely on tag-only BaseSyncJob filtering (cases may lack
    visible Flare tags). ``tags_identifiers`` is empty; Flare selection is in
    ``_extract_product_ids_from_case`` (device_vendor/product first, then tags).
    Prefer a Flare-dedicated Environment Name.
    """

    def __init__(self) -> None:
        super().__init__(
            job_name=constants.UPDATE_CASE_DESCRIPTION_SCRIPT_NAME,
            context_identifier=constants.UPDATE_CASE_DESCRIPTION_IDENTIFIER,
            tags_identifiers=[],
        )
        self.sync_limit = constants.CASES_SYNC_LIMIT
        self.product_alerts_limit = 0

    def _init_api_clients(self) -> None:
        return None

    def _extract_product_ids_from_case(self, job_case: JobCase) -> list[str]:
        return product_ids_from_flare_case(job_case)

    def map_product_data_to_case(self, job_case: JobCase) -> None:
        if not is_flare_case(job_case):
            return
        # SecOps rejects description writes on closed cases (same as Vega Sync Alerts).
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
        """Prefer One Platform involvedEvents; fall back to overview alert/event cards."""
        case_id = int(job_case.case_detail.id_)
        fields = self._fetch_event_fields_one_platform(case_id)
        if fields:
            return fields

        # Fallback: fields already present on case overview alerts / nested events.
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
            # AlertCard.security_event_cards may already be attached.
            nested = list(getattr(alert, "security_event_cards", None) or [])
            if not nested and isinstance(alert_dict, dict):
                nested = list(alert_dict.get("securityEventCards") or [])
            for event in nested or _iter_alert_events(alert_dict):
                flat = flatten_event_card_fields(event)
                if flat:
                    collected.append(flat)
            # Last resort: flatten alert-level fields / additional properties.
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
        # Same path as Vega/JobsScrips/Sync Alerts.py — TIPCommon routes to
        # OnePlatformSoarApi.change_case_description (PATCH /cases/{id}) when 1P.
        change_case_description(self.soar_job, case_id, description)

    def is_alert_and_product_closed(self, job_case: JobCase, product: Any) -> bool:
        return False


def main() -> None:
    UpdateCaseDescription().start()


if __name__ == "__main__":
    main()
