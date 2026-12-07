"""Test job — case description via One Platform ListCases (Flare products).

Discovery (Chronicle / One Platform — not legacy get_cases_ids_by_filter):
1. ListCases ``/cases`` with server-side filters:
   - products → Flare (``anyContains(products.displayName,'Flare')`` / OData any)
   - environment
   - updateTime window
   - open status when supported
2. Load overview for those IDs only; skip closed (do not burn sync_limit)
3. Safety checks: rule_generator / product fields still verified on overview

Auth: uses the job's existing ``soar_job`` session via TIPCommon
``get_soar_client`` — no SA JSON and no extra API key.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from requests.exceptions import HTTPError, JSONDecodeError
from TIPCommon.base.job.job_case import JobCase
from TIPCommon.rest.soar_api import get_case_overview_details, get_cases_by_timestamp_filter
from TIPCommon.rest.soar_platform_clients.api_client_factory import get_soar_client
from TIPCommon.rest.soar_platform_clients.one_platform_soar_api import OnePlatformSoarApi
from TIPCommon.utils import escape_odata_literal

from ..core import constants
from ..core.case_description import (
    alert_card_product_values,
    has_known_non_flare_product,
    is_flare_case_by_fields,
    product_ids_from_flare_case_by_fields,
)
from ..core.case_description_job import CaseDescriptionSyncJob

# Cap how many ListCases hits we pull before stopping (Flare-filtered).
_CANDIDATE_SCAN_MULTIPLIER = 20


def _nonempty(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _case_alerts(job_case: Any) -> list[Any]:
    case_detail = getattr(job_case, "case_detail", None) or job_case
    alerts = getattr(case_detail, "alerts", None) or []
    if isinstance(case_detail, dict):
        alerts = (
            case_detail.get("alerts")
            or case_detail.get("alertCards")
            or case_detail.get("alert_cards")
            or []
        )
    return list(alerts or [])


def _alert_rule_generators(job_case: Any) -> list[str]:
    """Collect alert rule_generator values (inlined for SecOps flat packaging)."""
    values: list[str] = []
    for alert in _case_alerts(job_case):
        if isinstance(alert, dict):
            text = _nonempty(alert.get("rule_generator") or alert.get("ruleGenerator"))
        else:
            text = _nonempty(getattr(alert, "rule_generator", None))
            if not text and hasattr(alert, "to_json"):
                try:
                    payload = alert.to_json()
                except Exception:
                    payload = {}
                if isinstance(payload, dict):
                    text = _nonempty(
                        payload.get("rule_generator") or payload.get("ruleGenerator")
                    )
        if text:
            values.append(text)
    seen: set[str] = set()
    unique: list[str] = []
    for item in values:
        key = item.casefold()
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _is_flare_rule_generator(value: Any) -> bool:
    text = _nonempty(value)
    if not text:
        return False
    return text.lower().startswith(str(constants.VENDOR_NAME).strip().lower())


def _case_has_flare_rule_generator(job_case: Any) -> bool:
    return any(_is_flare_rule_generator(value) for value in _alert_rule_generators(job_case))


def _case_id_from_list_row(row: dict[str, Any]) -> str:
    case_id = row.get("id") or row.get("caseId") or row.get("case_id")
    return str(case_id) if case_id is not None else ""


def _update_time_from_list_row(row: dict[str, Any]) -> int:
    raw = (
        row.get("updateTime")
        or row.get("update_time")
        or row.get("modificationTimeUnixTimeInMs")
        or 0
    )
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


def _list_row_is_closed(row: dict[str, Any]) -> bool | None:
    """Return True/False when ListCases row exposes status; None if unknown."""
    if "isClosed" in row:
        return bool(row.get("isClosed"))
    if "is_closed" in row:
        return bool(row.get("is_closed"))
    status = row.get("status")
    if status is None:
        return None
    if isinstance(status, bool):
        return status
    if isinstance(status, (int, float)):
        # CaseDataStatus.CLOSED == 2; OPENED/NEW/etc. are open-ish for sync.
        try:
            from TIPCommon.data_models import CaseDataStatus

            return int(status) == int(CaseDataStatus.CLOSED)
        except Exception:
            return int(status) == 2
    text = str(status).strip().upper()
    if not text:
        return None
    if text in {"CLOSED", "2", "CASE_STATUS_CLOSED", "CASE_DATA_STATE_CLOSED"}:
        return True
    if text in {
        "OPENED",
        "OPEN",
        "1",
        "NEW",
        "0",
        "ALL",
        "MERGED",
        "CREATION_PENDING",
    }:
        return False
    return None


class TestUpdateCaseDescriptionByFields(CaseDescriptionSyncJob):
    """Discover open Flare cases via ListCases products filter, then update descriptions."""

    def __init__(self) -> None:
        super().__init__(
            job_name=constants.TEST_UPDATE_CASE_DESCRIPTION_BY_FIELDS_SCRIPT_NAME,
            context_identifier=constants.TEST_UPDATE_CASE_DESCRIPTION_BY_FIELDS_IDENTIFIER,
            tags_identifiers=[],
        )
        self.sync_limit = constants.CASES_SYNC_LIMIT
        self.product_alerts_limit = 0
        # Max updateTime seen on ListCases / overview this run (for watermark).
        self._discovery_max_update_ms = 0
        # True when an open-status ListCases call succeeded (even with 0 rows).
        self._list_cases_open_query_ok = False
        self._candidate_update_ms: dict[str, int] = {}

    def _case_matches(self, job_case: JobCase) -> bool:
        if _case_has_flare_rule_generator(job_case):
            return True
        if is_flare_case_by_fields(job_case):
            return True
        if has_known_non_flare_product(job_case):
            return False
        case_id = int(job_case.case_detail.id_)
        event_fields = self._fetch_event_fields_one_platform(case_id)
        return is_flare_case_by_fields(job_case, event_field_maps=event_fields)

    def _product_ids(self, job_case: JobCase) -> list[str]:
        """Return Flare product IDs, or [] without event fetch when clearly non-Flare."""
        ids = product_ids_from_flare_case_by_fields(job_case)
        if ids:
            return ids

        if _case_has_flare_rule_generator(job_case):
            case_id = int(job_case.case_detail.id_)
            event_fields = self._fetch_event_fields_one_platform(case_id)
            return product_ids_from_flare_case_by_fields(
                job_case, event_field_maps=event_fields
            )

        if has_known_non_flare_product(job_case):
            products = alert_card_product_values(job_case)
            self.logger.info(
                f"Case {job_case.case_detail.id_}: skip non-Flare product {products}."
            )
            return []

        case_id = int(job_case.case_detail.id_)
        event_fields = self._fetch_event_fields_one_platform(case_id)
        ids = product_ids_from_flare_case_by_fields(
            job_case, event_field_maps=event_fields
        )
        if ids:
            self.logger.info(
                f"Case {case_id}: matched Flare via Alert.Product/event fields."
            )
            return ids
        return []

    def _list_cases_flare_one_platform(self) -> list[dict[str, Any]]:
        """ListCases on One Platform with server-side Flare products filter.

        Uses the job session only (no SA JSON / extra API key).
        """
        client = get_soar_client(self.soar_job)
        if not isinstance(client, OnePlatformSoarApi):
            self.logger.warn(
                "SOAR client is not OnePlatformSoarApi; cannot use ListCases "
                "products filter on this runtime."
            )
            return []

        start_ms = int(self.last_run_time or 0)
        page_size = max(self.sync_limit * _CANDIDATE_SCAN_MULTIPLIER, self.sync_limit)
        page_size = min(page_size, 1000)
        env_raw = str(getattr(self.params, "environment_name", "") or "")
        env = escape_odata_literal(env_raw)
        product = escape_odata_literal(constants.PRODUCT_NAME)

        # Official Chronicle ListCases filter dialect (products + open + env + time).
        chronicle_filter = (
            f"status='OPENED' and environment='{env}' and updateTime > {start_ms} "
            f"and anyContains(products.displayName,'{product}')"
        )
        # OData + open status (CaseDataStatus.OPENED == 1) — prefer before open-less.
        odata_open_status_int = (
            f"updateTime gt {start_ms} and environment eq '{env}' "
            f"and status eq 1 "
            f"and products/any(p: p/displayName eq '{product}')"
        )
        odata_open_status_enum = (
            f"updateTime gt {start_ms} and environment eq '{env}' "
            f"and status eq 'OPENED' "
            f"and products/any(p: p/displayName eq '{product}')"
        )
        # OData products only (may include closed — client skips + advances watermark).
        odata_products_any = (
            f"updateTime gt {start_ms} and environment eq '{env}' "
            f"and products/any(p: p/displayName eq '{product}')"
        )
        odata_product_eq = (
            f"updateTime gt {start_ms} and environment eq '{env}' "
            f"and product eq '{product}'"
        )

        def _odata_endpoint(filter_expr: str) -> str:
            return (
                f"/cases?$filter={quote(filter_expr, safe='')}"
                f"&$select=id,updateTime,status"
                f"&$expand=products,tags"
                f"&pageSize={page_size}&$orderBy=updateTime%20asc"
            )

        # (label, endpoint, open_filter_authoritative)
        # Authoritative open filters: empty result means no open Flare in window —
        # do NOT fall through to open-less products lists (those re-pull closed IDs).
        attempts: list[tuple[str, str, bool]] = [
            (
                "ListCases filter= products+OPENED",
                (
                    f"/cases?filter={quote(chronicle_filter, safe='')}"
                    f"&pageSize={page_size}&orderBy={quote('updateTime asc', safe='')}"
                    f"&expand=products"
                ),
                True,
            ),
            (
                "ListCases $filter products/any + status eq 1 (OPENED)",
                _odata_endpoint(odata_open_status_int),
                True,
            ),
            (
                "ListCases $filter products/any + status eq 'OPENED'",
                _odata_endpoint(odata_open_status_enum),
                True,
            ),
            # Fallbacks only if every open filter errors (not when they return 0).
            (
                "ListCases $filter products/any (no status; client skip closed)",
                _odata_endpoint(odata_products_any),
                False,
            ),
            (
                "ListCases $filter product eq Flare",
                _odata_endpoint(odata_product_eq),
                False,
            ),
        ]

        open_http_ok_empty = False
        for label, endpoint, open_authoritative in attempts:
            # Open-less fallbacks only when every open-status attempt errored.
            if not open_authoritative and open_http_ok_empty:
                self.logger.info(
                    f"Skipping discovery attempt ({label}): an open-status "
                    "ListCases already succeeded with 0 rows."
                )
                continue
            try:
                self.logger.info(
                    f"Discovery attempt ({label}): ListCases Flare product="
                    f"{constants.PRODUCT_NAME!r}, environment={env_raw!r}, "
                    f"updateTime > {start_ms}, pageSize={page_size}."
                )
                rows = client._paginate_results(endpoint, "cases")
                if rows is None:
                    rows = []
                self.logger.info(
                    f"Discovery attempt ({label}) returned {len(rows)} case row(s)."
                )
                if rows:
                    if open_authoritative:
                        self._list_cases_open_query_ok = True
                    return list(rows)
                if open_authoritative:
                    # Successful empty open query — do not fall through to closed lists.
                    open_http_ok_empty = True
                    self._list_cases_open_query_ok = True
            except Exception as exc:
                self.logger.warn(f"Discovery attempt ({label}) failed: {exc}")

        return []

    def _list_cases_timestamp_fallback(self) -> list[dict[str, Any]]:
        """TIPCommon One Platform timestamp list (no products clause) as fallback."""
        env = getattr(self.params, "environment_name", None)
        start_ms = int(self.last_run_time or 0)
        end_ms = int(getattr(self, "_cached_unix_now", 0) or 0)
        self.logger.warn(
            "Falling back to TIPCommon get_cases_by_timestamp_filter "
            "(no server-side products filter). Client-side Flare checks still apply."
        )
        try:
            return list(
                get_cases_by_timestamp_filter(
                    chronicle_soar=self.soar_job,
                    start_time=start_ms,
                    end_time=end_ms,
                    time_range_filter=1,
                    environments=[env] if env else [],
                    case_ids=None,
                )
                or []
            )
        except Exception as exc:
            self.logger.error(f"get_cases_by_timestamp_filter fallback failed: {exc}")
            return []

    def _note_discovery_update_ms(self, update_ms: int) -> None:
        """Track the newest ListCases/overview updateTime for watermark advance."""
        try:
            value = int(update_ms or 0)
        except (TypeError, ValueError):
            return
        if value > int(self._discovery_max_update_ms or 0):
            self._discovery_max_update_ms = value

    def _advance_watermark_past_discovery(self) -> None:
        """Move last-success past closed-only ListCases hits so runs do not stall.

        BaseSyncJob only advances from ``sorted_modified_ids`` (selected open cases).
        When every Flare hit is closed, that list is empty and the same
        ``updateTime gt last_run`` window is re-queried forever. Bump
        ``current_run_latest_timestamp_ms`` from discovery max updateTime instead.
        """
        max_seen = int(self._discovery_max_update_ms or 0)
        last_run = int(self.last_run_time or 0)
        if max_seen <= last_run:
            return
        self.current_run_latest_timestamp_ms = max_seen
        self.logger.info(
            "Advancing watermark past discovery window: "
            f"{last_run} → {max_seen} (no open Flare selected; "
            "avoids re-fetching the same closed ListCases page)."
        )

    def _fetch_candidate_case_ids(self) -> list[str]:
        """Return Flare-focused candidate case IDs from ListCases."""
        self._discovery_max_update_ms = int(self.last_run_time or 0)
        self._list_cases_open_query_ok = False
        scan_cap = max(self.sync_limit * _CANDIDATE_SCAN_MULTIPLIER, self.sync_limit)
        rows = self._list_cases_flare_one_platform()
        used_products_filter = bool(rows) or self._list_cases_open_query_ok
        if not rows and not self._list_cases_open_query_ok:
            rows = self._list_cases_timestamp_fallback()
        elif not rows and self._list_cases_open_query_ok:
            self.logger.info(
                "Open-status ListCases succeeded with 0 rows; "
                "skipping timestamp fallback (no open Flare in window)."
            )

        ordered: list[str] = []
        seen: set[str] = set()
        skipped_closed_from_list = 0
        # Case id -> ListCases updateTime (preferred watermark source).
        self._candidate_update_ms: dict[str, int] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            update_ms = _update_time_from_list_row(row)
            self._note_discovery_update_ms(update_ms)
            closed = _list_row_is_closed(row)
            if closed is True:
                skipped_closed_from_list += 1
                key = _case_id_from_list_row(row)
                if key:
                    self.processed_items.pop(key, None)
                continue
            key = _case_id_from_list_row(row)
            if not key or key in seen:
                continue
            seen.add(key)
            ordered.append(key)
            if update_ms:
                self._candidate_update_ms[key] = update_ms
            if len(ordered) >= scan_cap:
                break

        # Do NOT re-inject processed_items here. That pulls older open Flare case
        # IDs back every run (outside the updateTime window), fills sync_limit,
        # and can push the watermark backwards via stale modification_time.

        stale_pending = [
            str(case_id)
            for case_id in list(self.processed_items.keys())
            if str(case_id) not in seen
        ]
        if stale_pending:
            self.logger.info(
                f"Dropping {len(stale_pending)} stale processed_items id(s) "
                "not in this ListCases window (avoids re-sync loop)."
            )
            for key in stale_pending:
                self.processed_items.pop(key, None)

        mode = (
            "ListCases server-side products=Flare"
            if used_products_filter
            else "timestamp list + client-side Flare filter"
        )
        self.logger.info(
            f"Fetched {len(ordered)} candidate case id(s) via {mode} "
            f"(want up to {self.sync_limit} open Flare"
            + (
                f"; skipped {skipped_closed_from_list} closed from ListCases status"
                if skipped_closed_from_list
                else ""
            )
            + ")."
        )
        if ordered:
            preview = ", ".join(ordered[:25])
            suffix = "…" if len(ordered) > 25 else ""
            self.logger.info(f"Candidate case ids (preview): [{preview}]{suffix}")
        elif skipped_closed_from_list:
            self.logger.info(
                f"ListCases returned only closed Flare rows "
                f"({skipped_closed_from_list}); no open candidates to load."
            )
        return ordered

    def _get_cases_to_sync(self) -> list[JobCase]:
        """Load ListCases Flare candidates and keep open Flare cases only."""
        final_prepared_cases: list[JobCase] = []
        final_prepared_ids: list[tuple[str, int]] = []
        selected_flare_ids: list[str] = []
        skipped_non_flare_ids: list[str] = []
        skipped_closed_ids: list[str] = []
        skipped_no_ids: list[str] = []
        inspected = 0
        total_alerts_accumulated = 0

        for case_id in self._fetch_candidate_case_ids():
            if len(final_prepared_cases) >= self.sync_limit:
                self.logger.info(
                    f"Reached sync_limit={self.sync_limit} open Flare cases; "
                    "stopping candidate scan."
                )
                break
            try:
                case_details = get_case_overview_details(
                    self.soar_job,
                    case_id,
                    case_expand=["tags"],
                    alert_expand=["ClosureDetails"],
                )
                inspected += 1
                modification_time = int(
                    getattr(case_details, "modification_time_unix_time_ms", 0) or 0
                )
                self._note_discovery_update_ms(modification_time)

                if getattr(case_details, "is_closed", False):
                    skipped_closed_ids.append(str(case_id))
                    self.processed_items.pop(str(case_id), None)
                    self.logger.info(
                        f"Case {case_id}: SKIP closed "
                        "(does not count toward sync_limit)."
                    )
                    continue

                alert_count = len(case_details.alerts or [])
                if self.product_alerts_limit and total_alerts_accumulated + alert_count > (
                    self.product_alerts_limit
                ):
                    if total_alerts_accumulated == 0:
                        self.logger.info(
                            f"Case {case_id} has {alert_count} alerts, exceeding "
                            f"the limit ({self.product_alerts_limit}) alone. "
                            "Processing anyway to ensure progress."
                        )
                    else:
                        self.logger.info(
                            "Alert limit reached "
                            f"({total_alerts_accumulated}/{self.product_alerts_limit}). "
                            "Stopping candidate scan."
                        )
                        break

                case_details.alerts = list(reversed(case_details.alerts or []))
                job_case = JobCase(
                    case_detail=case_details, modification_time=modification_time
                )

                rule_generators = _alert_rule_generators(job_case)
                products = alert_card_product_values(job_case)
                is_flare_rg = _case_has_flare_rule_generator(job_case)
                is_flare_fields = is_flare_case_by_fields(job_case)

                if is_flare_rg or is_flare_fields:
                    self.logger.info(
                        f"Case {case_id}: KEEP open Flare — "
                        f"rule_generators={rule_generators}, products={products}."
                    )
                elif has_known_non_flare_product(job_case):
                    skipped_non_flare_ids.append(str(case_id))
                    self.processed_items.pop(str(case_id), None)
                    self.logger.info(
                        f"Case {case_id}: SKIP non-Flare product — "
                        f"rule_generators={rule_generators}, products={products}."
                    )
                    continue
                elif rule_generators:
                    skipped_non_flare_ids.append(str(case_id))
                    self.processed_items.pop(str(case_id), None)
                    self.logger.info(
                        f"Case {case_id}: SKIP non-Flare rule_generator — "
                        f"rule_generators={rule_generators}, products={products}."
                    )
                    continue
                else:
                    self.logger.info(
                        f"Case {case_id}: no clear Flare marker on overview; "
                        f"trying event/product resolution (products={products})."
                    )

                incident_ids = self._extract_product_ids_from_case(job_case)
                if not incident_ids:
                    skipped_no_ids.append(str(case_id))
                    self.processed_items.pop(str(case_id), None)
                    self.logger.info(
                        f"Case {case_id}: SKIP — not resolved as Flare with ids "
                        f"(rule_generators={rule_generators}, products={products})."
                    )
                    continue

                total_alerts_accumulated += alert_count
                # Description job does not need long-lived processed_items tracking;
                # keeping IDs caused the same open cases to be re-queued every run.
                self.processed_items.pop(str(case_id), None)
                watermark_ms = max(
                    modification_time,
                    int((getattr(self, "_candidate_update_ms", {}) or {}).get(str(case_id), 0) or 0),
                )
                final_prepared_cases.append(job_case)
                final_prepared_ids.append((str(case_id), watermark_ms))
                selected_flare_ids.append(str(case_id))

            except (HTTPError, JSONDecodeError) as e:
                self.logger.info(
                    f"Could not retrieve details for case {case_id}. Skipping. Error: {e}"
                )
            except Exception as e:
                self.logger.info(
                    f"Could not process case {case_id}. Skipping. Error: {e}"
                )

        # BaseSyncJob saves sorted_modified_ids[-1][1] — must be ascending by time.
        final_prepared_ids.sort(key=lambda item: item[1])
        self.sorted_modified_ids = final_prepared_ids
        if final_prepared_ids:
            # Never move the watermark backwards (regression re-opens the whole window).
            max_selected = int(final_prepared_ids[-1][1] or 0)
            last_run = int(self.last_run_time or 0)
            if max_selected < last_run:
                self.logger.warn(
                    "Selected-case watermark "
                    f"{max_selected} is older than last_run {last_run}; "
                    "keeping last_run to avoid re-processing loop."
                )
                self.current_run_latest_timestamp_ms = last_run
                self.sorted_modified_ids = []
            else:
                self.current_run_latest_timestamp_ms = max_selected
        else:
            self._advance_watermark_past_discovery()
        self.logger.info(
            "Open Flare-only selection complete: "
            f"selected_flare_case_ids={selected_flare_ids} "
            f"(count={len(selected_flare_ids)}); "
            f"inspected={inspected}; "
            f"skipped_closed_ids={skipped_closed_ids} "
            f"(count={len(skipped_closed_ids)}); "
            f"skipped_non_flare_ids={skipped_non_flare_ids} "
            f"(count={len(skipped_non_flare_ids)}); "
            f"skipped_no_product_ids={skipped_no_ids}."
        )
        if selected_flare_ids:
            self.logger.info(
                "Loading description updates for open Flare cases only: "
                + ", ".join(selected_flare_ids)
            )
        else:
            self.logger.info(
                "No open Flare cases selected this run "
                f"(ListCases products={constants.PRODUCT_NAME!r} / field checks)."
            )
        return final_prepared_cases


def main() -> None:
    TestUpdateCaseDescriptionByFields().start()


if __name__ == "__main__":
    main()
