"""Parse getAlertsEvents rows into per-alert buckets."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from .mapping import is_graphql_alert_id

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.types import SingleJson


def _unwrap_json(value: object, *, depth: int = 3) -> Any:
    """Decode JSON strings, including double-encoded payloads."""
    current = value
    for _ in range(depth):
        if not isinstance(current, str):
            return current
        text = current.strip()
        if not text:
            return current
        if text[0] not in '{["':
            return current
        try:
            current = json.loads(text)
        except json.JSONDecodeError:
            return current
    return current


def _rows_to_event_dicts(fields: list[Any], rows: list[Any]) -> list[SingleJson]:
    """Convert Splunk-style `{fields, rows}` tables into event dicts."""
    colnames: list[str] = []
    for field in fields:
        if isinstance(field, dict):
            colnames.append(str(field.get("name") or field.get("field") or "").strip())
        else:
            colnames.append(str(field).strip())
    if not colnames:
        return []
    parsed: list[SingleJson] = []
    for row in rows:
        if not isinstance(row, list):
            continue
        event = {colnames[index]: row[index] for index in range(min(len(colnames), len(row))) if colnames[index]}
        if event:
            parsed.append(event)
    return parsed


def parse_alert_events_results(results: object) -> list[SingleJson]:
    """Normalize getAlertsEvents `results` (list, dict, or JSON string) into event dicts."""
    if results is None or results == "":
        return []
    results = _unwrap_json(results)
    if isinstance(results, dict):
        fields = results.get("fields")
        rows = results.get("rows")
        if isinstance(fields, list) and isinstance(rows, list) and rows and not isinstance(rows[0], dict):
            tabular = _rows_to_event_dicts(fields, rows)
            if tabular:
                return tabular
        for key in ("results", "events", "items", "data", "rows"):
            nested = results.get(key)
            if isinstance(nested, list):
                results = nested
                break
        else:
            results = [results]
    if not isinstance(results, list):
        return []
    parsed: list[SingleJson] = []
    for item in results:
        item = _unwrap_json(item)
        if isinstance(item, dict):
            parsed.append(item)
    return parsed


def optional_int(value: object) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def graphql_alert_id(value: str) -> bool:
    return is_graphql_alert_id(value)


def same_alert_id(left: str, right: str) -> bool:
    if left == right:
        return True
    if graphql_alert_id(left) and graphql_alert_id(right):
        return left.casefold() == right.casefold()
    return False


def _event_owner_id(event: SingleJson) -> str:
    """Alert id stamped on a getAlertsEvents row, when the row has one."""
    for key in ("alertId", "alert_id", "vegaAlertId"):
        value = str(event.get(key) or "").strip()
        if value:
            return value
    return ""


def events_for_alert_bucket(results: object, alert_id: str) -> tuple[list[SingleJson], int]:
    """Keep rows for `alert_id` and count rows that belong to some other alert.

    Rows with no alert id stay in the parent `alerts[].alertId` bucket. Rows
    tagged with a different alert id are dropped so events are not copied
    onto the wrong alert.
    """
    alert_id = str(alert_id or "").strip()
    kept: list[SingleJson] = []
    dropped = 0
    for event in parse_alert_events_results(results):
        owner = _event_owner_id(event)
        if owner and not same_alert_id(owner, alert_id):
            dropped += 1
            continue
        kept.append(event)
    return kept, dropped


def dedupe_alert_ids(alert_ids: list[str]) -> list[str]:
    unique: list[str] = []
    seen: set[str] = set()
    for item in alert_ids or []:
        alert_id = str(item or "").strip()
        if not alert_id or alert_id in seen:
            continue
        seen.add(alert_id)
        unique.append(alert_id)
    return unique


def buckets_from_alerts_events(
    envelope: SingleJson,
    requested: list[str],
    log: Callable[..., None],
) -> dict[str, SingleJson]:
    """Map a getAlertsEvents payload onto the ids that were requested.

    Per-alert `alerts[]` buckets are the source of truth. Top-level
    `results` is used only for a single-id call that did not return
    `alerts`, so a batch response cannot smear every row onto every alert.
    """
    buckets = {alert_id: {"results": [], "total": None, "error": {}, "present": False} for alert_id in requested}
    raw_alerts = envelope.get("alerts") if isinstance(envelope, dict) else None
    if isinstance(raw_alerts, list) and raw_alerts:
        seen_ids: set[str] = set()
        for item in raw_alerts:
            if not isinstance(item, dict):
                continue
            raw_id = str(item.get("alertId") or "").strip()
            alert_id = next(
                (candidate for candidate in requested if same_alert_id(candidate, raw_id)),
                "",
            )
            if not alert_id:
                log(
                    "warn",
                    "getAlertsEvents returned alertId=%s which was not in "
                    "this batch; those events were not attached to another alert.",
                    raw_id or "<missing>",
                )
                continue
            if alert_id in seen_ids:
                log(
                    "warn",
                    "getAlertsEvents returned alertId=%s more than once; keeping the first bucket only.",
                    alert_id,
                )
                continue
            seen_ids.add(alert_id)
            error = item.get("error") if isinstance(item.get("error"), dict) else {}
            if error.get("code") or error.get("message"):
                buckets[alert_id] = {
                    "results": [],
                    "total": item.get("total"),
                    "error": error,
                    "present": True,
                }
                continue
            raw_results = item.get("results")
            parsed, dropped = events_for_alert_bucket(raw_results, alert_id)
            if dropped:
                log(
                    "warn",
                    "Dropped %s getAlertsEvents row(s) for alert %s because "
                    "they were tagged with a different alert id.",
                    dropped,
                    alert_id,
                )
            if not parsed and raw_results not in (None, "", [], {}):
                log(
                    "warn",
                    "getAlertsEvents returned results that did not parse to events (alertId=%s, type=%s).",
                    alert_id,
                    type(raw_results).__name__,
                )
            buckets[alert_id] = {
                "results": parsed,
                "returned": len(parsed) + dropped,
                "total": item.get("total"),
                "error": {},
                "present": True,
            }
        return buckets

    if len(requested) == 1:
        alert_id = requested[0]
        error = {}
        if isinstance(envelope, dict) and isinstance(envelope.get("error"), dict):
            error = envelope.get("error") or {}
        raw_results = envelope.get("results") if isinstance(envelope, dict) else None
        parsed: list[SingleJson] = []
        returned = 0
        if not (error.get("code") or error.get("message")):
            parsed, dropped = events_for_alert_bucket(raw_results, alert_id)
            returned = len(parsed) + dropped
            if dropped:
                log(
                    "warn",
                    "Dropped %s getAlertsEvents row(s) for alert %s because "
                    "they were tagged with a different alert id.",
                    dropped,
                    alert_id,
                )
            if not parsed and raw_results not in (None, "", [], {}):
                log(
                    "warn",
                    "getAlertsEvents returned results that did not parse to events (alertId=%s, type=%s).",
                    alert_id,
                    type(raw_results).__name__,
                )
        buckets[alert_id] = {
            "results": parsed,
            "returned": returned,
            "total": envelope.get("total") if isinstance(envelope, dict) else None,
            "error": error,
            "present": True,
        }
        return buckets

    top_error = {}
    if isinstance(envelope, dict) and isinstance(envelope.get("error"), dict):
        top_error = envelope.get("error") or {}
    if top_error.get("code") or top_error.get("message"):
        for alert_id in requested:
            buckets[alert_id] = {
                "results": [],
                "total": None,
                "error": top_error,
                "present": True,
            }
        return buckets
    log(
        "warn",
        "getAlertsEvents batch of %s alert id(s) did not include per-alert results; no events were assigned.",
        len(requested),
    )
    return buckets
