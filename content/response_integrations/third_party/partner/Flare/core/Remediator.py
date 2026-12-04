"""
Auto-remediation sync: closed SOAR Flare cases → Flare remediate.

Uses SOAR SDK only (no Google service account):
  - Prefer high-level SiemplifyAction methods when present
  - On connectors (SiemplifyBase), call the same SDK HTTP endpoints via session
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

from .constants import (
    DEFAULT_FLARE_ACTION_BATCH_SIZE,
    DEFAULT_SDK_HTTP_TIMEOUT,
    REMEDIATION_CLOSE_LOOKBACK_SECONDS,
    SOAR_CASE_DETAILS_PATH,
    SOAR_CASE_SEARCH_PATH,
    SOAR_DETAILS_GET_CAP,
    SOAR_SEARCH_PAGE_SIZE,
    SOAR_TIME_RANGE_MODIFIED,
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
            for key in ("ticket_id", "TicketId", "ticketId"):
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
    # SDK / HTTP helpers (works on SiemplifyAction and connector SiemplifyBase)
    # ------------------------------------------------------------------

    def _sdk_address(
        self,
        provider_method: str,
        *args,
        fallback_path: str = "",
    ) -> Optional[str]:
        provider = getattr(self.siemplify, "address_provider", None)
        method = (
            getattr(provider, provider_method, None)
            if provider is not None
            else None
        )
        if callable(method):
            try:
                return method(*args)
            except Exception as exc:
                self._log("warning", "%s failed: %s", provider_method, exc)

        api_root = getattr(self.siemplify, "API_ROOT", None)
        if not api_root or not fallback_path:
            return None
        base = (
            f"{str(api_root).rstrip('/')}/external/v1/sdk/{fallback_path}"
        )
        return (
            f"{base}&format=snake"
            if "?" in base
            else f"{base}?format=snake"
        )

    def _sdk_request(
        self,
        method: str,
        address: str,
        payload: Optional[dict] = None,
    ) -> Any:
        session = getattr(self.siemplify, "session", None)
        if session is None or not address:
            return None
        timeout = DEFAULT_SDK_HTTP_TIMEOUT
        try:
            if method.upper() == "GET":
                response = session.get(address, timeout=timeout)
            else:
                response = session.post(
                    address, json=payload or {}, timeout=timeout
                )
        except TypeError:
            # Some SOAR session wrappers do not accept timeout=.
            if method.upper() == "GET":
                response = session.get(address)
            else:
                response = session.post(address, json=payload or {})
        validate = getattr(self.siemplify, "validate_siemplify_error", None)
        if callable(validate):
            validate(response)
        else:
            response.raise_for_status()
        if not response.content:
            return None
        return response.json()

    def _load_case(self, case_id: Any) -> Any:
        if case_id is None or case_id == "":
            return None

        for method_name in ("get_case_by_id", "_get_case_by_id"):
            method = getattr(self.siemplify, method_name, None)
            if not callable(method):
                continue
            try:
                return method(case_id)
            except Exception as exc:
                self._log("warning", "%s(%s) failed: %s", method_name, case_id, exc)

        # Connector / SiemplifyBase fallback: CaseFullDetails HTTP API
        address = self._sdk_address(
            "provide_get_case_full_details_address",
            case_id,
            False,
            fallback_path=f"CaseFullDetails/{quote(str(case_id), safe='')}/false",
        )
        if not address:
            return None
        try:
            return self._sdk_request("GET", address)
        except Exception as exc:
            self._log("warning", "CaseFullDetails(%s) failed: %s", case_id, exc)
            return None

    def _case_ids_for_ticket(self, ticket_id: str) -> list:
        method = getattr(self.siemplify, "get_cases_by_ticket_id", None)
        if callable(method):
            try:
                return _to_list(method(ticket_id))
            except Exception as exc:
                self._log("warning", "get_cases_by_ticket_id(%s) failed: %s", ticket_id, exc)

        # Connector fallback: GetCasesByFilter with ticked_ids_free_search
        address = self._sdk_address(
            "provide_get_cases_by_filter_address",
            fallback_path="GetCasesByFilter",
        )
        if not address:
            return []
        payload = {
            "ticked_ids_free_search": ticket_id,
            "environments": [],
            "case_ids_free_search": "",
            "products": [],
            "analysts": [],
            "status": [],
            "tags": [],
            "start_time_unix_time_in_ms": -1,
            "end_time_unix_time_in_ms": -1,
            "case_names": [],
            "priorities": [],
            "wall_data_free_search": "",
            "stages": [],
            "networks": [],
            "case_types": [],
            "entities_free_search": "",
        }
        try:
            return _to_list(self._sdk_request("POST", address, payload))
        except Exception as exc:
            self._log(
                "warning",
                "GetCasesByFilter(ticket=%s) failed: %s",
                ticket_id,
                exc,
            )
            return []

    def _alerts_for_case(self, case_id: Any) -> Any:
        """Load alert payloads for a case when CaseFullDetails is thin."""
        address = self._sdk_address(
            "provide_get_alerts_full_details_address",
            case_id,
            False,
            fallback_path=(
                f"AlertsFullDetails/{quote(str(case_id), safe='')}/false"
            ),
        )
        if not address:
            return None
        try:
            return self._sdk_request("GET", address)
        except Exception:
            # Classic path is GET; some tenants expose POST AlertFullDetails only.
            return None

    def _enrich_case_payload(self, case_id: Any, case_obj: Any) -> Any:
        """Ensure case payload includes events/UIDs when possible."""
        if case_obj is None:
            return None
        if extract_flare_uids_from_obj(case_obj):
            return case_obj
        alerts = self._alerts_for_case(case_id)
        if alerts is None:
            return case_obj
        if isinstance(case_obj, dict):
            merged = dict(case_obj)
            merged["alerts_full_details"] = alerts
            return merged
        return {"case": case_obj, "alerts_full_details": alerts}

    def _cases_from_ticket_id(self, ticket_id: str) -> list:
        cases = []
        for case_id in self._case_ids_for_ticket(ticket_id):
            case_obj = self._enrich_case_payload(case_id, self._load_case(case_id))
            if case_obj is not None:
                cases.append((str(case_id), case_obj))
        return cases

    def _ticket_ids_closed_since(self, ts_ms: int) -> list:
        method = getattr(
            self.siemplify,
            "get_alerts_ticket_ids_from_cases_closed_since_timestamp",
            None,
        )
        if callable(method):
            try:
                return _to_list(method(ts_ms, self.rule_generator))
            except Exception as exc:
                self._log("warning", "Closed-case ticket lookup failed: %s", exc)

        address = self._sdk_address(
            "provide_close_case_alerts_ticket_ids_address",
            fallback_path="GetAlertsTicketIdsFromCasesClosedSinceTimestamp",
        )
        if not address:
            return []
        payload = {
            "time_stamp_unix_ms": str(ts_ms),
            "rule_generator": self.rule_generator,
            "include_dismissed_alerts": False,
        }
        try:
            return _to_list(self._sdk_request("POST", address, payload))
        except Exception as exc:
            self._log("warning", "Closed-case ticket HTTP lookup failed: %s", exc)
            return []

    def _closed_case_ids(self, start_time: Optional[datetime]) -> list:
        ts_ms = self._query_start_ms(start_time)
        # Always pass start_time_from explicitly — SDK defaults to last 30 days and
        # can silently drop older cases even when filtering by close_time.
        # Do not filter by tags server-side — Flare matching is done after load
        # via vendor/tags/UID heuristics (case_tags can vary by platform).
        kwargs = {
            "status": "CLOSE",
            "start_time_from_unix_time_in_ms": _EPOCH_MS,
            "close_time_from_unix_time_in_ms": ts_ms,
            "sort_by": "CLOSE_TIME",
            "sort_order": "DESC",
            "max_results": 1000,
        }

        method = getattr(self.siemplify, "get_cases_ids_by_filter", None)
        if callable(method):
            try:
                return _to_list(
                    method(
                        kwargs["status"],
                        start_time_from_unix_time_in_ms=kwargs[
                            "start_time_from_unix_time_in_ms"
                        ],
                        close_time_from_unix_time_in_ms=kwargs[
                            "close_time_from_unix_time_in_ms"
                        ],
                        sort_by=kwargs["sort_by"],
                        sort_order=kwargs["sort_order"],
                        max_results=kwargs["max_results"],
                    )
                )
            except TypeError:
                try:
                    return _to_list(method("CLOSE"))
                except Exception as exc:
                    self._log("warning", "get_cases_ids_by_filter failed: %s", exc)
            except Exception as exc:
                self._log("warning", "get_cases_ids_by_filter failed: %s", exc)

        address = self._sdk_address(
            "provide_get_cases_ids_by_filter_address",
            fallback_path="GetCasesIdByFilter",
        )
        if not address:
            return []
        try:
            return _to_list(self._sdk_request("POST", address, kwargs))
        except Exception as exc:
            self._log("warning", "GetCasesIdByFilter HTTP lookup failed: %s", exc)
            return []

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

    def _api_root(self) -> str:
        return str(
            getattr(self.siemplify, "API_ROOT", "")
            or getattr(self.siemplify, "api_root", "")
            or ""
        ).rstrip("/")

    def _search_closed_cases(self, start_time: Optional[datetime]) -> list:
        """Closed cases since the baseline. Does not filter by rule_generator."""
        since_ms = self._query_start_ms(start_time)
        until_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        session = getattr(self.siemplify, "session", None)
        root = self._api_root()
        if session is not None and root:
            return self._search_closed_cases_rest(session, root, since_ms, until_ms)
        loaded = []
        for case_id in self._closed_case_ids(start_time):
            case_obj = self._enrich_case_payload(case_id, self._load_case(case_id))
            if isinstance(case_obj, dict):
                loaded.append(case_obj)
            if len(loaded) >= SOAR_DETAILS_GET_CAP:
                break
        return loaded

    def _search_closed_cases_rest(self, session, root: str, since_ms: int, until_ms: int) -> list:
        url = f"{root}/{SOAR_CASE_SEARCH_PATH}?format=camel"
        payload = {
            "isCaseClosed": True,
            "title": VENDOR_NAME,
            "startTime": datetime.fromtimestamp(
                max(0, since_ms) / 1000, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "endTime": datetime.fromtimestamp(
                max(0, until_ms) / 1000, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "timeRangeFilter": SOAR_TIME_RANGE_MODIFIED,
            "pageSize": SOAR_SEARCH_PAGE_SIZE,
            "requestedPage": 0,
        }
        try:
            environment = str(
                self.siemplify.context.connector_info.environment or ""
            ).strip()
        except Exception:
            environment = ""
        if environment:
            payload["environments"] = [environment]
        try:
            response = session.post(url, json=payload, timeout=DEFAULT_SDK_HTTP_TIMEOUT)
            response.raise_for_status()
            body = response.json() if callable(getattr(response, "json", None)) else {}
        except Exception as exc:
            self._log("warning", "Closed-case SOAR search failed: %s", exc)
            return []
        if isinstance(body, list):
            rows = body
        elif isinstance(body, dict):
            rows = body.get("results") or body.get("Results") or []
        else:
            rows = []
        cases = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            case_id = row.get("id") or row.get("Id") or row.get("caseId")
            merged = dict(row)
            # Search rows are often thin (title/status only). Always load
            # CaseFullDetails so multi-alert cyberAlerts/securityEvents are present.
            if case_id:
                details = self._load_case_rest(session, root, str(case_id))
                if isinstance(details, dict) and details:
                    merged.update(details)
                enriched = self._enrich_case_payload(case_id, merged)
                if isinstance(enriched, dict):
                    merged = enriched
            if not (
                merged.get("ticket_id")
                or merged.get("TicketId")
                or merged.get("ticketId")
                or merged.get("alerts")
                or merged.get("cyberAlerts")
                or merged.get("cyber_alerts")
                or merged.get("events")
                or merged.get("securityEvents")
                or extract_flare_uids_from_obj(merged)
            ):
                # Still keep the row when tracking might match later via enrich.
                if not case_id:
                    continue
            cases.append(merged)
            if len(cases) >= SOAR_DETAILS_GET_CAP:
                break
        return cases

    def _load_case_rest(self, session, root: str, case_id: str) -> dict:
        path = SOAR_CASE_DETAILS_PATH.format(case_id=quote(str(case_id), safe=""))
        url = f"{root}/{path}?format=camel"
        try:
            response = session.get(url, timeout=DEFAULT_SDK_HTTP_TIMEOUT)
            response.raise_for_status()
            payload = response.json() if callable(getattr(response, "json", None)) else {}
        except Exception as exc:
            self._log("warning", "GetCaseFullDetails failed for case %s: %s", case_id, exc)
            return {}
        return payload if isinstance(payload, dict) else {}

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
