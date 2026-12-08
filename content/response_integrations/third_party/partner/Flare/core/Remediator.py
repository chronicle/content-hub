"""
Auto-remediation sync: closed SOAR Flare cases → Flare remediate.

Uses Chronicle One Platform SOAR APIs via the connector session only
(no Google service account, no SecOps API key / AppKey from the user):
  - ListCases ``GET /cases`` (closed + products=Flare + updateTime window)
  - GetCase / caseAlerts / involvedEvents:formatted for UID extraction
  - First run: record the current time and do not search older closed cases
  - Later runs: fetch closed since last_successful_check_timestamp
  - Flare remediate API uses a fixed batch size of 10
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import quote, unquote

from TIPCommon.rest.custom_types import HttpMethod
from TIPCommon.rest.soar_api import validate_response
from TIPCommon.rest.soar_platform_clients.api_client_factory import get_soar_client
from TIPCommon.rest.soar_platform_clients.one_platform_soar_api import OnePlatformSoarApi
from TIPCommon.utils import escape_odata_literal

from .constants import (
    DEFAULT_FLARE_ACTION_BATCH_SIZE,
    PRODUCT_NAME,
    REMEDIATION_CLOSE_LOOKBACK_SECONDS,
    SOAR_DETAILS_GET_CAP,
    SOAR_SEARCH_PAGE_SIZE,
    VENDOR_NAME,
)
from .utils import (
    flare_url_for_uid,
    parse_iso_timestamp,
    safe_log,
    utc_now_iso,
)

logger = logging.getLogger(__name__)

# Epoch used when no remediation checkpoint exists yet ("get all closed cases").
_EPOCH_MS = 0

# Fields that carry Flare event UIDs (example.json metadata.uid + connector packing).
# (Explicit key checks live in _extract_uids_from_event.)

_FLARE_URL_UID_RE = re.compile(
    r"(?:app\.flare\.io/#/|firework/events/)([^\s\"'<>]+)",
    re.IGNORECASE,
)

# CaseFullDetails / AlertsFullDetails keys across snake + camel formats.
_CASE_ALERT_LIST_KEYS = (
    "alerts",
    "Alarms",
    "cyber_alerts",
    "cyberAlerts",
    "Alerts",
    "alertCards",
    "alert_cards",
)
_ALERT_EVENT_LIST_KEYS = (
    "events",
    "Events",
    "security_events",
    "securityEvents",
    "SecurityEvents",
    "securityEventCards",
    "security_event_cards",
    "involvedRelations",
    "involved_relations",
)
_EVENT_NEST_KEYS = (
    "additional_properties",
    "additionalProperties",
    "AdditionalProperties",
    "fields",
    "Fields",
    "_rawDataFields",
    "_raw_Data_Fields",
    "rawDataFields",
    "raw_data_fields",
)


def _normalize_uid(value: Any) -> Optional[str]:
    """Return a non-empty uid string, or None."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in ("null", "none"):
        return None
    return text


def _add_uid_string(value: Any, found: set) -> None:
    """Add uid value(s). Supports CSV lists from extensions.flare_uids."""
    text = _normalize_uid(value)
    if not text:
        return
    if "," in text and not text.startswith("{") and not text.startswith("["):
        for part in text.split(","):
            uid = _normalize_uid(part)
            if uid:
                found.add(uid)
        return
    found.add(text)


def _uid_from_flare_url(url: Any, found: set) -> None:
    text = _normalize_uid(url)
    if not text:
        return
    for match in _FLARE_URL_UID_RE.finditer(text):
        uid = _normalize_uid(unquote(match.group(1)).rstrip("/"))
        if uid:
            found.add(uid)


def _as_mapping(value: Any) -> Optional[dict]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
            except Exception:
                return None
            return parsed if isinstance(parsed, dict) else None
    return None


def _fields_from_event_card(card: dict) -> dict:
    """Flatten SOAR event-card field groups into a plain dict."""
    payload: dict = {}
    groups = card.get("fields")
    if not isinstance(groups, list):
        groups = card.get("Fields") or []
    for group in groups:
        if not isinstance(group, dict):
            continue
        items = group.get("items")
        if not isinstance(items, list):
            items = group.get("Items") or []
        for item in items:
            if not isinstance(item, dict):
                continue
            key = str(
                item.get("originalName")
                or item.get("OriginalName")
                or item.get("name")
                or item.get("Name")
                or ""
            ).strip()
            if not key:
                continue
            payload[key] = item.get("value") if "value" in item else item.get("Value")
    return payload


def _extract_uids_from_event(event: Any, found: set) -> None:
    """Extract UIDs from a single SOAR/Flare event object only."""
    if event is None:
        return
    if not isinstance(event, dict):
        try:
            attrs = getattr(event, "__dict__", None)
            if isinstance(attrs, dict):
                event = attrs
            else:
                return
        except Exception:
            return

    # Merge nested SOAR bags so Label / product_log_id survive camelCase + raw fields.
    merged = dict(event)
    for nest_key in _EVENT_NEST_KEYS:
        nested = _as_mapping(event.get(nest_key))
        if nested:
            for key, value in nested.items():
                merged.setdefault(key, value)
    for key, value in _fields_from_event_card(event).items():
        merged.setdefault(key, value)

    meta = merged.get("metadata")
    if isinstance(meta, dict):
        if "uid" in meta:
            _add_uid_string(meta.get("uid"), found)
        if meta.get("flare_url"):
            _uid_from_flare_url(meta.get("flare_url"), found)

    # CaseFullDetails keeps the Flare uid in product_log_id / flare_uid Labels.
    # DeviceEventClassID is the event category (event_type), not the uid.
    for key in (
        "product_log_id",
        "productLogId",
        "flare_uid",
        "flareUid",
        "event_class_id",
        "EventClassId",
        "eventClassId",
    ):
        if key in merged:
            _add_uid_string(merged.get(key), found)
    if merged.get("flare_url"):
        _uid_from_flare_url(merged.get("flare_url"), found)

    # Dive into nested bags that still look like full event payloads.
    for nest_key in _EVENT_NEST_KEYS:
        nested = _as_mapping(event.get(nest_key))
        if not nested:
            continue
        if any(
            k in nested
            for k in (
                "metadata",
                "details",
                "product_log_id",
                "flare_uid",
                "events",
            )
        ):
            _extract_uids_from_event(nested, found)

    # Connector packs the original Flare event JSON into details.
    details = merged.get("details")
    if isinstance(details, str):
        stripped = details.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                _extract_uids_from_event(parsed, found)
            elif isinstance(parsed, list):
                for item in parsed:
                    _extract_uids_from_event(item, found)
    elif isinstance(details, dict):
        _extract_uids_from_event(details, found)


def _iter_case_alerts(case_obj: Any) -> list:
    """Return alert objects from a CaseFullDetails-style payload."""
    if case_obj is None:
        return []
    if isinstance(case_obj, dict):
        collected: list = []
        seen: set = set()
        for key in _CASE_ALERT_LIST_KEYS:
            alerts = case_obj.get(key)
            if not isinstance(alerts, list):
                continue
            for alert in alerts:
                if not isinstance(alert, dict):
                    continue
                marker = id(alert)
                if marker in seen:
                    continue
                seen.add(marker)
                collected.append(alert)
        if collected:
            return collected
        # Enriched connector payload
        nested = case_obj.get("alerts_full_details") or case_obj.get("alertsFullDetails")
        if nested is not None:
            return _iter_case_alerts(nested)
        # Ticket stub / already an alert-shaped object
        if any(
            k in case_obj
            for k in (
                "events",
                "Events",
                "securityEvents",
                "ticket_id",
                "TicketId",
                "ticketId",
            )
        ):
            return [case_obj]
        return []
    try:
        attrs = getattr(case_obj, "__dict__", None)
        if isinstance(attrs, dict):
            return _iter_case_alerts(attrs)
    except Exception:
        pass
    return []


def _iter_alert_events(alert_obj: Any) -> list:
    if alert_obj is None:
        return []
    if isinstance(alert_obj, dict):
        collected: list = []
        seen: set = set()
        for key in _ALERT_EVENT_LIST_KEYS:
            events = alert_obj.get(key)
            if not isinstance(events, list):
                continue
            for event in events:
                if not isinstance(event, dict):
                    continue
                marker = id(event)
                if marker in seen:
                    continue
                seen.add(marker)
                collected.append(event)
        return collected
    try:
        events = getattr(alert_obj, "events", None)
        if isinstance(events, list):
            return [item for item in events if isinstance(item, dict)]
        attrs = getattr(alert_obj, "__dict__", None)
        if isinstance(attrs, dict):
            return _iter_alert_events(attrs)
    except Exception:
        pass
    return []


def _add_extension_flare_uid(alert: Any, found: set) -> None:
    """Read the single FlareUid extension. Ignore the plural flare_uids list."""
    if not isinstance(alert, dict):
        return
    extensions = alert.get("extensions") or alert.get("Extensions") or {}
    if not isinstance(extensions, dict):
        return
    for key in ("FlareUid", "flareUid", "flare_uid"):
        if key in extensions:
            _add_uid_string(extensions.get(key), found)


def extract_flare_uids_from_obj(obj: Any, found: Optional[set] = None) -> set:
    """
    Extract Flare UIDs from every alert/event on the fetched case.

    Only real Flare uid fields are used (flare_uid / product_log_id /
    extensions.FlareUid / metadata.uid). ticket_id is never passed to remediate.
    """
    if found is None:
        found = set()

    if obj is None:
        return found

    # Prefer case → cyber_alerts/alerts → security_events/events scoping.
    alerts = _iter_case_alerts(obj)
    if alerts:
        for alert in alerts:
            events = _iter_alert_events(alert)
            _add_extension_flare_uid(alert, found)
            if events:
                for event in events:
                    _extract_uids_from_event(event, found)
            elif isinstance(alert, dict):
                # Alert with no nested events: allow explicit uid fields only.
                for key in (
                    "product_log_id",
                    "productLogId",
                    "flare_uid",
                    "flareUid",
                    "event_class_id",
                    "EventClassId",
                    "eventClassId",
                ):
                    if key in alert:
                        _add_uid_string(alert.get(key), found)
                # Do NOT use alert.extensions.flare_uids — older merged
                # cases can carry oversized CSV lists from prior runs.

        # If cyber_alerts events were thin, also try alerts_full_details.
        if not found and isinstance(obj, dict):
            nested = obj.get("alerts_full_details") or obj.get("alertsFullDetails")
            if nested is not None:
                extract_flare_uids_from_obj(nested, found)

    # One Platform involvedEvents:formatted (case-level list).
    if isinstance(obj, dict):
        for key in ("involvedEvents", "involved_events", "securityEventCards"):
            involved = obj.get(key)
            if isinstance(involved, list):
                for event in involved:
                    _extract_uids_from_event(event, found)

    if found:
        return found

    # Fallback: treat payload as a single event/alert.
    if isinstance(obj, dict):
        events = _iter_alert_events(obj)
        if events:
            for event in events:
                _extract_uids_from_event(event, found)
            return found
        _extract_uids_from_event(obj, found)
        return found

    if isinstance(obj, list):
        for item in obj:
            extract_flare_uids_from_obj(item, found)
        return found

    try:
        attrs = getattr(obj, "__dict__", None)
        if isinstance(attrs, dict) and attrs:
            extract_flare_uids_from_obj(attrs, found)
    except Exception:
        pass

    return found



def _collect_ticket_ids(obj: Any) -> set:
    found: set = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key in (
                "ticket_id",
                "TicketId",
                "ticketId",
                # One Platform caseAlerts often expose the SOAR ticket as identifier.
                "identifier",
                "Identifier",
            ):
                value = node.get(key)
                if value not in (None, ""):
                    found.add(str(value).strip())
            for value in node.values():
                if isinstance(value, (dict, list)):
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(obj)
    return found


def _to_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, (tuple, set)):
        return list(value)
    return [value]


def _list_row_is_closed(row: dict[str, Any]) -> bool:
    """True when a ListCases row looks closed (for products-only fallback)."""
    if "isClosed" in row:
        return bool(row.get("isClosed"))
    if "is_closed" in row:
        return bool(row.get("is_closed"))
    status = row.get("status")
    if status is None:
        return False
    if isinstance(status, bool):
        return status
    if isinstance(status, (int, float)):
        try:
            from TIPCommon.data_models import CaseDataStatus

            return int(status) == int(CaseDataStatus.CLOSED)
        except Exception:
            return int(status) == 2
    text = str(status).strip().upper()
    return text in {"CLOSED", "2", "CASE_STATUS_CLOSED", "CASE_DATA_STATE_CLOSED", "CLOSE"}


def _case_is_flare(case_obj: Any, vendor_name: str = VENDOR_NAME) -> bool:
    """Heuristic: Flare connector cases are tagged / vendored with VENDOR_NAME."""
    markers = {vendor_name, VENDOR_NAME, "Flare", "Flare-Verify", "Flare Verify"}
    markers = {m for m in markers if m}

    def _matches(value: Any) -> bool:
        text = str(value or "").strip()
        if not text:
            return False
        return any(m == text or m in text for m in markers)

    # Structured fields only (avoid stringifying the whole case blob).
    field_keys = (
        "device_vendor",
        "device_product",
        "rule_generator",
        "vendor",
        "product",
        "Vendor",
        "Product",
        "RuleGenerator",
    )
    if isinstance(case_obj, dict):
        for key in field_keys:
            if _matches(case_obj.get(key)):
                return True
    for key in field_keys:
        if _matches(getattr(case_obj, key, None)):
            return True

    tags = []
    for attr in ("tags", "case_tags", "Tags"):
        raw = getattr(case_obj, attr, None)
        if raw:
            tags.extend([str(t) for t in _to_list(raw)])
    if isinstance(case_obj, dict):
        for key in ("tags", "case_tags", "Tags"):
            if case_obj.get(key):
                tags.extend([str(t) for t in _to_list(case_obj.get(key))])
    if any(_matches(t) for t in tags):
        return True

    # Nested alert/event vendor fields (CaseFullDetails).
    for alert in _iter_case_alerts(case_obj):
        if isinstance(alert, dict):
            for key in field_keys:
                if _matches(alert.get(key)):
                    return True
        for event in _iter_alert_events(alert):
            if isinstance(event, dict):
                for key in field_keys:
                    if _matches(event.get(key)):
                        return True
    return False


class SoarRemediator:
    """Sync closed SOAR Flare cases → Flare remediate (no Google SA)."""

    def __init__(
        self,
        flare_manager,
        siemplify,
        rule_generator: str = VENDOR_NAME,
        state: Optional[dict] = None,
        logger_instance=None,
    ) -> None:
        self.flare = flare_manager
        self.siemplify = siemplify
        self.action_batch_size = DEFAULT_FLARE_ACTION_BATCH_SIZE
        self.rule_generator = (rule_generator or VENDOR_NAME).strip() or VENDOR_NAME
        self.state = state if isinstance(state, dict) else {
            "last_successful_check_timestamp": None,
            "processed_alerts": {},
        }
        self.state.setdefault("processed_alerts", {})
        self.logger = logger_instance or logger

    def _log(self, level: str, msg: str, *args) -> None:
        safe_log(self.logger, level, msg, *args)

    def get_query_start_time(self) -> Optional[datetime]:
        """
        Return the last successful remediation timestamp.

        None means this connector has not started remediation yet. The first
        run records the current time and does not search older closed cases.
        """
        return parse_iso_timestamp(self.state.get("last_successful_check_timestamp"))

    def _query_start_ms(self, start_time: Optional[datetime]) -> int:
        """Closed-case search lower bound, with a short lookback overlap.

        Checkpoint still advances to the current run time. The lookback only
        widens the next search so a close that SOAR indexed late is not skipped.
        Already-remediated cases are skipped via processed_alerts.
        """
        if start_time is None:
            return _EPOCH_MS
        ms = int(start_time.timestamp() * 1000)
        lookback_ms = int(REMEDIATION_CLOSE_LOOKBACK_SECONDS) * 1000
        return max(0, ms - lookback_ms)

    # ------------------------------------------------------------------
    # Chronicle One Platform helpers (connector session — no SA JSON)
    # ------------------------------------------------------------------

    def _one_platform_client(self) -> Optional[OnePlatformSoarApi]:
        """Return OnePlatformSoarApi using the connector/job session, or None."""
        try:
            client = get_soar_client(self.siemplify)
        except Exception as exc:
            self._log("warning", "get_soar_client failed: %s", exc)
            return None
        if isinstance(client, OnePlatformSoarApi):
            return client
        self._log(
            "warning",
            "SOAR client is not OnePlatformSoarApi; auto-remediation requires "
            "Chronicle One Platform (uses the connector session — no SA JSON "
            "or SecOps API key).",
        )
        return None

    def _environment_name(self) -> str:
        try:
            return str(
                self.siemplify.context.connector_info.environment or ""
            ).strip()
        except Exception:
            return ""

    def _list_closed_flare_cases(
        self,
        client: OnePlatformSoarApi,
        since_ms: int,
    ) -> list[dict]:
        """ListCases: closed Flare cases updated after since_ms."""
        env_raw = self._environment_name()
        env = escape_odata_literal(env_raw)
        product = escape_odata_literal(PRODUCT_NAME)
        page_size = min(max(SOAR_SEARCH_PAGE_SIZE, SOAR_DETAILS_GET_CAP), 1000)

        # Chronicle filter dialect + OData variants (same approach as the
        # Flare Case Description Job, but status=CLOSED).
        chronicle_filter = (
            f"status='CLOSED' and environment='{env}' and updateTime > {since_ms} "
            f"and anyContains(products.displayName,'{product}')"
        )
        odata_closed_int = (
            f"updateTime gt {since_ms} and environment eq '{env}' "
            f"and status eq 2 "
            f"and products/any(p: p/displayName eq '{product}')"
        )
        odata_closed_enum = (
            f"updateTime gt {since_ms} and environment eq '{env}' "
            f"and status eq 'CLOSED' "
            f"and products/any(p: p/displayName eq '{product}')"
        )
        odata_products_only = (
            f"updateTime gt {since_ms} and environment eq '{env}' "
            f"and products/any(p: p/displayName eq '{product}')"
        )

        def _odata_endpoint(filter_expr: str) -> str:
            return (
                f"/cases?$filter={quote(filter_expr, safe='')}"
                f"&$select=id,updateTime,status"
                f"&$expand=products,tags"
                f"&pageSize={page_size}&$orderBy=updateTime%20asc"
            )

        attempts: list[tuple[str, str, bool]] = [
            (
                "ListCases filter= products+CLOSED",
                (
                    f"/cases?filter={quote(chronicle_filter, safe='')}"
                    f"&pageSize={page_size}&orderBy={quote('updateTime asc', safe='')}"
                    f"&expand=products"
                ),
                True,
            ),
            (
                "ListCases $filter products/any + status eq 2 (CLOSED)",
                _odata_endpoint(odata_closed_int),
                True,
            ),
            (
                "ListCases $filter products/any + status eq 'CLOSED'",
                _odata_endpoint(odata_closed_enum),
                True,
            ),
            (
                "ListCases $filter products/any (no status; client keep closed)",
                _odata_endpoint(odata_products_only),
                False,
            ),
        ]

        closed_http_ok_empty = False
        last_error: Exception | None = None
        for _label, endpoint, closed_authoritative in attempts:
            if not closed_authoritative and closed_http_ok_empty:
                continue
            try:
                rows = client._paginate_results(endpoint, "cases")
                if rows is None:
                    rows = []
                if rows:
                    if not closed_authoritative:
                        rows = [
                            row
                            for row in rows
                            if isinstance(row, dict) and _list_row_is_closed(row)
                        ]
                    count = len(rows)
                    self._log(
                        "info",
                        "Found %s closed Flare case(s)%s.",
                        count,
                        f" in {env_raw}" if env_raw else "",
                    )
                    return list(rows)
                if closed_authoritative:
                    closed_http_ok_empty = True
            except Exception as exc:
                last_error = exc

        if last_error is not None and not closed_http_ok_empty:
            self._log(
                "warning",
                "Could not look up closed Flare cases. The next run will try again. %s",
                last_error,
            )
        else:
            self._log(
                "info",
                "No closed Flare cases to remediate%s.",
                f" in {env_raw}" if env_raw else "",
            )
        return []

    def _fetch_involved_events(
        self,
        client: OnePlatformSoarApi,
        case_id: str,
    ) -> list:
        try:
            response = client._make_request(
                HttpMethod.GET,
                f"/cases/{case_id}/caseAlerts/-/involvedEvents:formatted",
            )
            validate_response(response, validate_json=True)
            payload = response.json()
        except Exception as exc:
            self._log(
                "warning",
                "Case %s: One Platform involvedEvents fetch failed: %s",
                case_id,
                exc,
            )
            return []

        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            events = (
                payload.get("events")
                or payload.get("securityEventCards")
                or payload.get("involvedEvents")
                or []
            )
            return events if isinstance(events, list) else []
        return []

    def _normalize_one_platform_case(
        self,
        overview: dict,
        involved_events: list,
    ) -> dict:
        """Shape One Platform case/alerts/events for existing UID/ticket helpers."""
        merged = dict(overview)
        alerts = (
            overview.get("alertCards")
            or overview.get("caseAlerts")
            or overview.get("alerts")
            or overview.get("cyberAlerts")
            or []
        )
        if not isinstance(alerts, list):
            alerts = []
        # Prefer a shallow copy so we can attach events without mutating client cache.
        normalized_alerts = []
        for alert in alerts:
            if isinstance(alert, dict):
                normalized_alerts.append(dict(alert))
            else:
                normalized_alerts.append(alert)
        if involved_events:
            for alert in normalized_alerts:
                if isinstance(alert, dict) and not (
                    alert.get("securityEvents")
                    or alert.get("events")
                    or alert.get("securityEventCards")
                ):
                    alert["securityEvents"] = list(involved_events)
            merged["involvedEvents"] = list(involved_events)
        merged["alerts"] = normalized_alerts
        merged["cyberAlerts"] = normalized_alerts
        merged["alertCards"] = normalized_alerts
        return merged

    def _load_case_one_platform(
        self,
        client: OnePlatformSoarApi,
        case_id: str,
    ) -> dict:
        """Load GetCase + caseAlerts + involvedEvents for UID extraction."""
        if not case_id:
            return {}
        try:
            client.params.case_id = case_id
            # Expand tags/products when the overview path supports it.
            client.params.case_expand = "tags,products"
            client.params.alert_expand = None
            overview = client.get_case_overview_details()
        except Exception as exc:
            self._log(
                "warning",
                "One Platform GetCase overview failed for case %s: %s",
                case_id,
                exc,
            )
            overview = {}
        if not isinstance(overview, dict):
            overview = {}
        events = self._fetch_involved_events(client, case_id)
        return self._normalize_one_platform_case(overview, events)

    def _remember_tickets(self, tickets: Optional[list]) -> None:
        """Keep ticket ids this connector packaged so later closes can be matched."""
        tracked = [
            str(item).strip()
            for item in (self.state.get("tracked_tickets") or [])
            if str(item).strip()
        ]
        seen = set(tracked)
        for ticket in tickets or []:
            text = str(ticket or "").strip()
            if text and text not in seen:
                seen.add(text)
                tracked.append(text)
        self.state["tracked_tickets"] = tracked[-5000:]

    def _ticket_ids_in(self, obj: Any) -> set:
        return _collect_ticket_ids(obj)

    def _case_is_tracked(self, case_obj: Any) -> bool:
        tracked = {
            str(item).strip()
            for item in (self.state.get("tracked_tickets") or [])
            if str(item).strip()
        }
        if not tracked or not isinstance(case_obj, dict):
            return False
        return bool(self._ticket_ids_in(case_obj) & tracked)

    def _search_closed_cases(self, start_time: Optional[datetime]) -> list:
        """Closed Flare cases since the baseline via One Platform ListCases."""
        since_ms = self._query_start_ms(start_time)
        client = self._one_platform_client()
        if client is None:
            return []

        rows = self._list_closed_flare_cases(client, since_ms)
        cases: list = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            case_id = row.get("id") or row.get("caseId") or row.get("case_id")
            if case_id in (None, ""):
                continue
            details = self._load_case_one_platform(client, str(case_id))
            merged = dict(row)
            if details:
                merged.update(details)
            cases.append(merged)
            if len(cases) >= SOAR_DETAILS_GET_CAP:
                break
        return cases

    def fetch_closed_flare_cases(self, start_time: Optional[datetime]) -> list:
        """Return tracked closed cases. Untracked closes are ignored."""
        tracked = [
            str(item).strip()
            for item in (self.state.get("tracked_tickets") or [])
            if str(item).strip()
        ]
        if not tracked:
            self._log(
                "info",
                "No ingested Flare tickets are tracked yet, so closed cases were not checked.",
            )
            return []

        results: list = []
        seen_keys: set = set()
        for case_obj in self._search_closed_cases(start_time):
            if not isinstance(case_obj, dict) or not self._case_is_tracked(case_obj):
                continue
            case_id = case_obj.get("id") or case_obj.get("Id") or case_obj.get("caseId")
            key = f"case:{case_id}" if case_id not in (None, "") else "ticket:" + ",".join(
                sorted(self._ticket_ids_in(case_obj))
            )
            if key in seen_keys:
                continue
            seen_keys.add(key)
            results.append((key, case_obj))
        if results:
            self._log(
                "info",
                "Closed-case search kept %s tracked Flare case(s).",
                len(results),
            )
        return results

    def resolve_targets(self, closed_items: list) -> tuple:
        processed = self.state.get("processed_alerts") or {}
        pending: list = []
        seen: set = set()
        skipped = 0
        per_item: dict = {}

        for key, payload in closed_items:
            if key in processed:
                skipped += 1
                prev = processed.get(key) or {}
                prev_uids = prev.get("flare_uids") or []
                for uid in prev_uids:
                    self._log(
                        "info",
                        "Already remediated Flare event uid=%s flare_url=%s",
                        uid,
                        flare_url_for_uid(uid),
                    )
                continue

            uids = sorted(extract_flare_uids_from_obj(payload))
            if not uids:
                self._log(
                    "info",
                    "Closed item %s had no extractable Flare UID.",
                    key,
                )
                continue

            self._log(
                "info",
                "Closed item %s: extracted %d uid(s) from case alert events.",
                key,
                len(uids),
            )

            new_uids = [uid for uid in uids if uid not in seen]
            for uid in new_uids:
                seen.add(uid)
                pending.append(uid)
                self._log(
                    "info",
                    "Found closed Flare case — will remediate uid=%s flare_url=%s",
                    uid,
                    flare_url_for_uid(uid),
                )
            per_item[key] = new_uids

        return pending, skipped, per_item

    def _result(
        self,
        message: str,
        *,
        applied: int = 0,
        applied_uids: Optional[list] = None,
        checked: int = 0,
        skipped: int = 0,
        pending_count: int = 0,
        checkpoint_used: str = "",
        new_checkpoint: Optional[str] = None,
        errors: Optional[list] = None,
    ) -> dict:
        return {
            "message": message,
            "remediated_count": applied,
            "remediated_uids": applied_uids or [],
            "alerts_checked": checked,
            "already_processed_skipped": skipped,
            "pending_remediation_count": pending_count,
            "checkpoint_used": checkpoint_used,
            "new_checkpoint_saved": new_checkpoint,
            "errors": errors or [],
            "state": self.state,
        }

    def run_once(self, ingest_tickets: Optional[list] = None) -> dict:
        self._remember_tickets(ingest_tickets)
        start_time = self.get_query_start_time()
        current_run = utc_now_iso()
        if start_time is None:
            self.state["last_successful_check_timestamp"] = current_run
            msg = (
                "Remediation starts from this run. Cases closed before "
                f"{current_run} are not sent to Flare."
            )
            self._log("info", msg)
            return self._result(
                msg,
                checkpoint_used="START_FROM_NOW",
                new_checkpoint=current_run,
            )

        checkpoint_label = start_time.astimezone(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

        closed_items = self.fetch_closed_flare_cases(start_time)
        pending, skipped, per_item = self.resolve_targets(closed_items)

        result = {"applied": 0, "applied_uids": [], "errors": []}
        if pending:
            result = self.flare.remediate_events(
                pending, batch_size=self.action_batch_size
            )
            applied_uids = result.get("applied_uids") or pending[
                : int(result.get("applied") or 0)
            ]
            for uid in applied_uids:
                self._log(
                    "info",
                    "Remediated Flare event uid=%s flare_url=%s",
                    uid,
                    flare_url_for_uid(uid),
                )

        # Advance after a clean run (including empty windows) to current_run.
        # Search uses checkpoint minus REMEDIATION_CLOSE_LOOKBACK_SECONDS so
        # SOAR lag near the boundary cannot drop a close. Keep the timestamp
        # when Flare remediate failed, or when closed cases had no Flare UID.
        can_advance = not result["errors"] and (
            not closed_items
            or result["applied"] > 0
            or (skipped > 0 and not pending)
        )

        new_checkpoint = None
        if can_advance:
            self.state["last_successful_check_timestamp"] = current_run
            new_checkpoint = current_run
            processed = self.state.setdefault("processed_alerts", {})
            for key, uids in per_item.items():
                processed[key] = {
                    "flare_uids": uids,
                    "action": "remediate",
                    "processed_at": current_run,
                    "status": "closed",
                }
            if len(processed) > 5000:
                items = sorted(
                    processed.items(),
                    key=lambda kv: kv[1].get("processed_at") or "",
                    reverse=True,
                )
                self.state["processed_alerts"] = dict(items[:4000])

        if result["errors"]:
            msg = (
                f"Remediation sync completed with errors: "
                f"{result['applied']} remediated, "
                f"{len(result['errors'])} batch error(s). Checkpoint not advanced."
            )
        elif not closed_items:
            msg = (
                "No closed Flare SOAR cases/alerts since "
                f"{checkpoint_label}. Checkpoint advanced to {new_checkpoint}."
            )
        elif not pending and skipped:
            msg = (
                f"All {skipped} closed item(s) already processed. "
                f"Checkpoint advanced to {new_checkpoint}."
            )
        elif not pending:
            msg = (
                f"No Flare UIDs extracted from {len(closed_items)} closed item(s). "
                f"Checkpoint {'advanced' if new_checkpoint else 'not advanced'}."
            )
        else:
            msg = (
                f"Remediation sync completed: {result['applied']} Flare event(s) "
                f"remediated from {len(closed_items)} closed SOAR item(s)."
            )

        self._log("info", msg)
        return self._result(
            msg,
            applied=result["applied"],
            applied_uids=pending[: result["applied"]] if result["applied"] else [],
            checked=len(closed_items),
            skipped=skipped,
            pending_count=len(pending),
            checkpoint_used=checkpoint_label,
            new_checkpoint=new_checkpoint,
            errors=result["errors"],
        )


# Backwards-compatible alias
SecOpsRemediator = SoarRemediator
