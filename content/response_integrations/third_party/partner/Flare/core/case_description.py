"""Build Flare SecOps case descriptions (ungrouped Labels vs grouped playbook layout)."""
from __future__ import annotations

import json
from typing import Any

from .AlertPackager import _title
from .constants import DEVICE_PRODUCT, PRODUCT_NAME, VENDOR_NAME
from .event_type_field_mapping import map_event_type_fields

_FLARE_MARKERS = frozenset(
    {
        str(VENDOR_NAME).strip().lower(),
        str(DEVICE_PRODUCT).strip().lower(),
        str(PRODUCT_NAME).strip().lower(),
        "flare",
    }
)

# Packaged event keys that are scaffolding, not MD Labels.
_SCAFFOLDING_KEYS = frozenset(
    {
        "details",
        "flare_uid",
        "flare_url",
        "StartTime",
        "EndTime",
        "name",
        "device_vendor",
        "device_product",
        "product_log_id",
        "DeviceEventClassID",
        "severity",
        "sa_rule_severity",
        "event_type",
        "status",
        "remediated_at",
        "tenant_id",
        "alert_id",
        "alert_name",
        "alert_channel_id",
        "alert_channel_name",
        "alert_channel_type",
        "search_types",
        "risks",
        "estimated_created_at",
        "matched_at",
        "description",
        "source_name",
        "source_id",
        "category",
        "tags",
        "notes",
        "DestinationHostName",
        "identifier_id",
        "identifier_name",
        "DestinationUserName",
        "SourceUserName",
        "ThreatActor",
        "domain",
        "ip",
        "hostname",
        "user",
        "url",
        "hash",
    }
)


def _nonempty(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text or text.lower() in {"none", "null", "n/a"}:
        return ""
    return text


def _matches_flare(value: Any) -> bool:
    text = _nonempty(value).lower()
    if not text:
        return False
    return text in _FLARE_MARKERS or any(m in text for m in _FLARE_MARKERS if m)


def _tag_names(raw: Any) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, str):
        return [raw]
    names: list[str] = []
    if isinstance(raw, (list, tuple, set)):
        for item in raw:
            if isinstance(item, dict):
                name = item.get("displayName") or item.get("name") or item.get("tag")
                if name is not None:
                    names.append(str(name))
            elif item is not None:
                names.append(str(item))
    return names


def flatten_event_card_fields(card: Any) -> dict[str, Any]:
    """Flatten SOAR event-card field groups (or a plain dict) into key → value."""
    if card is None:
        return {}
    if not isinstance(card, dict):
        fields_attr = getattr(card, "fields", None)
        if fields_attr is not None:
            card = {"fields": fields_attr}
        else:
            attrs = getattr(card, "__dict__", None)
            card = attrs if isinstance(attrs, dict) else {}
    payload: dict[str, Any] = {}
    # Top-level keys that look like packed event fields.
    for key, value in card.items():
        if key in {"fields", "Fields", "items", "Items"}:
            continue
        if isinstance(value, (dict, list)):
            continue
        payload[str(key)] = value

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
            key = _nonempty(
                item.get("originalName")
                or item.get("OriginalName")
                or item.get("name")
                or item.get("Name")
            )
            if not key:
                continue
            payload[key] = item.get("value") if "value" in item else item.get("Value")
    return payload


def parse_details_event(fields: dict[str, Any]) -> dict[str, Any] | None:
    """Return the original Flare event JSON from the packaged ``details`` field."""
    details = fields.get("details")
    if isinstance(details, dict):
        return details
    if not isinstance(details, str):
        return None
    stripped = details.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    try:
        parsed = json.loads(stripped)
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _alert_vendor_product_match(alert: Any) -> bool:
    if alert is None:
        return False
    if isinstance(alert, dict):
        for key in (
            "device_vendor",
            "device_product",
            "deviceVendor",
            "deviceProduct",
            "vendor",
            "product",
        ):
            if _matches_flare(alert.get(key)):
                return True
        return False
    for attr in ("device_vendor", "device_product", "vendor", "product"):
        if _matches_flare(getattr(alert, attr, None)):
            return True
    return False


def is_flare_case(case_obj: Any, vendor_name: str = VENDOR_NAME) -> bool:
    """True if case/alerts look Flare-sourced.

    Order: ``device_vendor`` / ``device_product`` first, then tags / products.
    """
    markers = {str(vendor_name).strip().lower(), *_FLARE_MARKERS}
    markers.discard("")

    def _tag_hit(value: Any) -> bool:
        text = _nonempty(value).lower()
        return bool(text) and (text in markers or any(m in text for m in markers))

    case_detail = getattr(case_obj, "case_detail", None) or case_obj
    alerts = getattr(case_detail, "alerts", None) or []
    if isinstance(case_detail, dict):
        alerts = (
            case_detail.get("alerts")
            or case_detail.get("alertCards")
            or case_detail.get("alert_cards")
            or []
        )

    # 1) device_vendor / device_product on alerts (and case-level if present).
    if _alert_vendor_product_match(case_detail):
        return True
    for alert in alerts:
        if _alert_vendor_product_match(alert):
            return True

    # 2) Fall back to tags / products / rule_generator.
    tag_sources: list[Any] = []
    for attr in ("tags", "case_tags", "Tags", "products"):
        if isinstance(case_detail, dict):
            tag_sources.append(case_detail.get(attr))
        else:
            tag_sources.append(getattr(case_detail, attr, None))
    for raw in tag_sources:
        if any(_tag_hit(t) for t in _tag_names(raw)):
            return True

    for alert in alerts:
        if isinstance(alert, dict):
            for key in ("rule_generator", "ruleGenerator", "tags", "case_tags"):
                val = alert.get(key)
                if key in {"tags", "case_tags"}:
                    if any(_tag_hit(t) for t in _tag_names(val)):
                        return True
                elif _tag_hit(val):
                    return True
        else:
            if _tag_hit(getattr(alert, "rule_generator", None)):
                return True
    return False


def is_grouped_case(case_obj: Any) -> bool:
    """Grouped when the case has more than one alert."""
    case_detail = getattr(case_obj, "case_detail", None) or case_obj
    alerts = getattr(case_detail, "alerts", None)
    if alerts is None and isinstance(case_detail, dict):
        alerts = case_detail.get("alerts") or case_detail.get("alertCards") or []
    if alerts is not None:
        return len(list(alerts)) > 1
    alert_count = getattr(case_detail, "alert_count", None)
    if alert_count is None and isinstance(case_detail, dict):
        alert_count = case_detail.get("alertCount") or case_detail.get("alert_count")
    try:
        return int(alert_count or 0) > 1
    except (TypeError, ValueError):
        return False


def _labels_from_fields(fields: dict[str, Any]) -> dict[str, str]:
    """Prefer MD Labels from ``details``; else keep non-scaffolding packed keys."""
    event = parse_details_event(fields)
    if event is not None:
        return {
            label: "" if value is None else str(value)
            for label, value in map_event_type_fields(event).items()
        }
    labels: dict[str, str] = {}
    for key, value in fields.items():
        if key in _SCAFFOLDING_KEYS:
            continue
        # Labels from mapping use human titles (often with spaces).
        if " " not in str(key) and not str(key)[:1].isupper():
            continue
        text = "" if value is None else str(value)
        labels[str(key)] = text
    return labels


def _title_from_fields(fields: dict[str, Any], fallback: str = "") -> str:
    event = parse_details_event(fields)
    if event is not None:
        title = _title(event)
        if title:
            return title
    for key in ("name", "title", "Title"):
        text = _nonempty(fields.get(key))
        if text:
            return text
    return _nonempty(fallback) or "Flare - No Title"


def build_ungrouped_description(fields: dict[str, Any], fallback_title: str = "") -> str:
    """Ungrouped layout: MD title, then ``Label: value`` lines from field mapping."""
    title = _title_from_fields(fields, fallback=fallback_title)
    labels = _labels_from_fields(fields)
    lines = [title, ""]
    for label, value in labels.items():
        lines.append(f"{label}: {value}")
    # Always surface Flare pointers when present (even if not in MD Labels).
    for key, header in (("flare_uid", "Flare UID"), ("flare_url", "Flare URL")):
        text = _nonempty(fields.get(key))
        if text and not any(line.startswith(f"{header}:") for line in lines):
            lines.append(f"{header}: {text}")
    return "\n".join(lines).rstrip() + "\n"


def _field(fields: dict[str, Any], *keys: str) -> str:
    for key in keys:
        text = _nonempty(fields.get(key))
        if text:
            return text
    return ""


def build_grouped_description(alert_count: int, fields: dict[str, Any]) -> str:
    """Grouped layout matching the Flare Case Description playbook."""
    monitored = _field(fields, "DestinationHostName", "hostname")
    ident_name = _field(fields, "identifier_name")
    ident_id = _field(fields, "identifier_id")
    severity = _field(fields, "severity", "sa_rule_severity")
    category = _field(fields, "event_type", "DeviceEventClassID", "category")
    count = max(int(alert_count or 0), 1)

    lines = [
        (
            f"This case groups {count} Flare alerts that share the same monitored "
            "identifier, event type, and severity."
        ),
        "",
        f"Monitored Identifier: {monitored}",
        f"Identifier Name: {ident_name}",
        f"Identifier ID: {ident_id}",
        f"Severity: {severity}",
        "",
        f"Alert Count: {count}",
        "",
        "Category:",
        category,
        "",
        "Alert Rules (set on Flare):",
        f"Alert ID: {_field(fields, 'alert_id')}",
        f"Alert Name: {_field(fields, 'alert_name')}",
        f"Alert Channel ID: {_field(fields, 'alert_channel_id')}",
        f"Alert Channel Name: {_field(fields, 'alert_channel_name')}",
        f"Alert Channel Type: {_field(fields, 'alert_channel_type')}",
        f"Search Types: {_field(fields, 'search_types')}",
        f"Risks: {_field(fields, 'risks')}",
    ]
    return "\n".join(lines).rstrip() + "\n"


def build_case_description(
    *,
    grouped: bool,
    alert_count: int,
    event_fields: list[dict[str, Any]],
    fallback_title: str = "",
) -> str:
    """Choose grouped vs ungrouped text from the first usable event field map."""
    fields: dict[str, Any] = {}
    for candidate in event_fields:
        if candidate:
            fields = candidate
            break
    if grouped:
        return build_grouped_description(alert_count, fields)
    return build_ungrouped_description(fields, fallback_title=fallback_title)


def product_ids_from_flare_case(case_obj: Any) -> list[str]:
    """Stable product IDs for BaseSyncJob tracking (uids / alert identifiers)."""
    if not is_flare_case(case_obj):
        return []
    case_detail = getattr(case_obj, "case_detail", None) or case_obj
    alerts = getattr(case_detail, "alerts", None) or []
    if isinstance(case_detail, dict):
        alerts = (
            case_detail.get("alerts")
            or case_detail.get("alertCards")
            or []
        )
    ids: set[str] = set()
    for alert in alerts:
        if isinstance(alert, dict):
            for key in (
                "ticket_id",
                "ticketId",
                "identifier",
                "siem_alert_id",
                "siemAlertId",
                "id",
                "id_",
            ):
                text = _nonempty(alert.get(key))
                if text:
                    ids.add(text)
                    break
            continue
        for attr in ("ticket_id", "identifier", "siem_alert_id", "id_"):
            text = _nonempty(getattr(alert, attr, None))
            if text:
                ids.add(text)
                break
    if not ids:
        case_id = getattr(case_detail, "id_", None)
        if case_id is None and isinstance(case_detail, dict):
            case_id = case_detail.get("id")
        if case_id is not None:
            ids.add(str(case_id))
    return sorted(ids)
