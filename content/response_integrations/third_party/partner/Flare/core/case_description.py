"""Build Flare SecOps case descriptions (ungrouped Labels vs grouped layout)."""
from __future__ import annotations

import json
from typing import Any

from .AlertPackager import _title
from .constants import DEVICE_PRODUCT, INTEGRATION_NAME, PRODUCT_NAME, VENDOR_NAME
from .event_type_field_mapping import map_event_type_fields

_FLARE_MARKERS = frozenset(
    {
        str(VENDOR_NAME).strip().lower(),
        str(DEVICE_PRODUCT).strip().lower(),
        str(PRODUCT_NAME).strip().lower(),
        str(INTEGRATION_NAME).strip().lower(),
        "flare",
    }
)

# Packager sets device_vendor=VENDOR_NAME, device_product=PRODUCT_NAME.
_VENDOR_PRODUCT_MARKERS = frozenset(
    {
        str(VENDOR_NAME).strip().lower(),
        str(DEVICE_PRODUCT).strip().lower(),
        str(PRODUCT_NAME).strip().lower(),
    }
)
_INTEGRATION_MARKERS = frozenset(
    {str(INTEGRATION_NAME).strip().lower()}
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


_PRODUCT_FIELD_KEYS = (
    "device_product",
    "deviceProduct",
    "product",
    "Product",
    "device_vendor",
    "deviceVendor",
    "vendor",
    "Vendor",
)


def _marker_hit(value: Any, markers: set[str]) -> bool:
    text = _nonempty(value).lower()
    if not text or not markers:
        return False
    return text in markers or any(m == text or m in text for m in markers)


def _alert_as_dict(alert: Any) -> dict[str, Any]:
    if alert is None:
        return {}
    if isinstance(alert, dict):
        return alert
    if hasattr(alert, "to_json"):
        try:
            payload = alert.to_json()
            if isinstance(payload, dict):
                return payload
        except Exception:
            pass
    attrs = getattr(alert, "__dict__", None)
    return attrs if isinstance(attrs, dict) else {}


def _iter_field_group_values(alert: Any) -> list[tuple[str, Any]]:
    """Yield (name, value) from alert field groups / event cards (Alert.Product)."""
    found: list[tuple[str, Any]] = []
    payload = _alert_as_dict(alert)

    def _consume_groups(groups: Any) -> None:
        if not isinstance(groups, list):
            return
        for group in groups:
            if not isinstance(group, dict):
                # FieldsGroup object
                items = getattr(group, "items", None) or []
                for item in items:
                    name = _nonempty(
                        getattr(item, "original_name", None)
                        or getattr(item, "name", None)
                    )
                    if name:
                        found.append((name, getattr(item, "value", None)))
                continue
            items = group.get("items") or group.get("Items") or []
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                name = _nonempty(
                    item.get("originalName")
                    or item.get("OriginalName")
                    or item.get("name")
                    or item.get("Name")
                )
                if name:
                    found.append(
                        (name, item.get("value") if "value" in item else item.get("Value"))
                    )

    # Alert-level field groups (TIPCommon AlertCard.fields_groups).
    groups = getattr(alert, "fields_groups", None)
    if groups:
        _consume_groups(groups)
    _consume_groups(payload.get("fieldsGroups") or payload.get("fields") or [])

    # Nested security events (playbook [Alert.Product] often comes from here).
    events = list(getattr(alert, "security_event_cards", None) or [])
    if not events:
        events = list(
            payload.get("securityEventCards")
            or payload.get("security_event_cards")
            or payload.get("events")
            or []
        )
    for event in events:
        event_dict = _alert_as_dict(event)
        for key in _PRODUCT_FIELD_KEYS:
            if key in event_dict:
                found.append((key, event_dict.get(key)))
        _consume_groups(event_dict.get("fields") or event_dict.get("fieldsGroups") or [])
        # Flattened event-card fields already converted elsewhere.
        flat = flatten_event_card_fields(event)
        for key in _PRODUCT_FIELD_KEYS:
            if key in flat:
                found.append((key, flat.get(key)))
    return found


def _alert_fields_match(alert: Any, markers: set[str], keys: tuple[str, ...] = _PRODUCT_FIELD_KEYS) -> bool:
    if alert is None or not markers:
        return False

    payload = _alert_as_dict(alert)
    for key in keys:
        if _marker_hit(payload.get(key), markers):
            return True
        # Object attributes (AlertCard.device_product, etc.).
        snake = key[0].lower() + "".join(
            ("_" + c.lower() if c.isupper() else c) for c in key[1:]
        ) if any(c.isupper() for c in key) else key
        for attr in {key, snake, key.lower()}:
            if hasattr(alert, attr) and _marker_hit(getattr(alert, attr, None), markers):
                return True

    # Playbook-style Alert.Product / Product from field groups + nested events.
    product_names = {
        "product",
        "device_product",
        "deviceproduct",
        "device_vendor",
        "devicevendor",
        "vendor",
    }
    for name, value in _iter_field_group_values(alert):
        if name.lower().replace(" ", "_") in product_names or name.lower() in product_names:
            if _marker_hit(value, markers):
                return True

    # Packager rule_generator is "Flare-..." / "Flare - No Title".
    for key in ("rule_generator", "ruleGenerator"):
        if _marker_hit(payload.get(key), markers):
            return True
        if _marker_hit(getattr(alert, "rule_generator", None), markers):
            return True

    # display_id / identifier often "Flare:<uid>".
    for key in ("identifier", "display_id", "displayId", "ticket_id", "ticketId"):
        text = _nonempty(payload.get(key))
        if not text and hasattr(alert, key):
            text = _nonempty(getattr(alert, key, None))
        if text and text.lower().startswith(tuple(m for m in markers if m)):
            return True
    return False


def _alert_vendor_product_match(alert: Any) -> bool:
    return _alert_fields_match(alert, set(_FLARE_MARKERS), _PRODUCT_FIELD_KEYS)


def _case_alerts(case_obj: Any) -> list[Any]:
    case_detail = getattr(case_obj, "case_detail", None) or case_obj
    alerts = getattr(case_detail, "alerts", None) or []
    if isinstance(case_detail, dict):
        alerts = (
            case_detail.get("alerts")
            or case_detail.get("alertCards")
            or case_detail.get("alert_cards")
            or []
        )
    return list(alerts or [])


def _case_detail(case_obj: Any) -> Any:
    return getattr(case_obj, "case_detail", None) or case_obj


def matches_integration_name(case_obj: Any, integration_name: str = INTEGRATION_NAME) -> bool:
    """True when case/alerts look like they came from this SecOps integration name.

    Checks case ``products`` / ``source`` and alert ``product`` / ``device_product``
    for ``INTEGRATION_NAME`` (packager + platform product field).
    """
    markers = {str(integration_name).strip().lower()}
    markers.discard("")
    if not markers:
        return False

    def _hit(value: Any) -> bool:
        text = _nonempty(value).lower()
        return bool(text) and (text in markers or any(m in text for m in markers))

    case_detail = _case_detail(case_obj)
    # Case-level products / source from overview cards.
    for attr in ("products", "source", "product"):
        raw = case_detail.get(attr) if isinstance(case_detail, dict) else getattr(case_detail, attr, None)
        if attr == "products":
            if any(_hit(t) for t in _tag_names(raw)):
                return True
        elif _hit(raw):
            return True

    if _alert_fields_match(case_detail, markers, _PRODUCT_FIELD_KEYS):
        return True
    for alert in _case_alerts(case_obj):
        # Includes Alert.Product from event/field groups (playbook trigger field).
        if _alert_fields_match(alert, markers, _PRODUCT_FIELD_KEYS):
            return True
    return False


def matches_vendor_product_fields(case_obj: Any) -> bool:
    """True when product/vendor fields match packager constants (Alert.Product)."""
    markers = set(_VENDOR_PRODUCT_MARKERS)
    markers.discard("")
    case_detail = _case_detail(case_obj)
    if _alert_fields_match(case_detail, markers, _PRODUCT_FIELD_KEYS):
        return True
    return any(
        _alert_fields_match(alert, markers, _PRODUCT_FIELD_KEYS)
        for alert in _case_alerts(case_obj)
    )


def alert_card_product_values(case_obj: Any) -> list[str]:
    """Product/vendor strings already on overview alert cards (no event fetch)."""
    values: list[str] = []
    for alert in _case_alerts(case_obj):
        payload = _alert_as_dict(alert)
        for key in (
            "device_product",
            "deviceProduct",
            "product",
            "Product",
            "device_vendor",
            "deviceVendor",
            "vendor",
            "Vendor",
        ):
            text = _nonempty(payload.get(key))
            if not text and hasattr(alert, key):
                text = _nonempty(getattr(alert, key, None))
            if not text and key == "device_product":
                text = _nonempty(getattr(alert, "device_product", None))
            if not text and key == "device_vendor":
                text = _nonempty(getattr(alert, "device_vendor", None))
            if text:
                values.append(text)
    # De-dupe preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for item in values:
        key = item.casefold()
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def has_known_non_flare_product(case_obj: Any) -> bool:
    """True when alert cards already name a product and none of them are Flare.

    Used to skip expensive involvedEvents fetches for non-Flare products.
    """
    values = alert_card_product_values(case_obj)
    if not values:
        return False
    markers = set(_FLARE_MARKERS)
    markers.discard("")
    return not any(_marker_hit(value, markers) for value in values)


def is_flare_rule_generator(value: Any, vendor_name: str = VENDOR_NAME) -> bool:
    """True when ``rule_generator`` starts with Flare (packager: ``Flare-…``)."""
    text = _nonempty(value)
    if not text:
        return False
    prefix = str(vendor_name or VENDOR_NAME).strip().lower()
    return bool(prefix) and text.lower().startswith(prefix)


def alert_rule_generators(case_obj: Any) -> list[str]:
    """Collect non-empty ``rule_generator`` values from case alert cards."""
    values: list[str] = []
    for alert in _case_alerts(case_obj):
        if isinstance(alert, dict):
            text = _nonempty(alert.get("rule_generator") or alert.get("ruleGenerator"))
        else:
            text = _nonempty(getattr(alert, "rule_generator", None))
            if not text:
                payload = _alert_as_dict(alert)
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


def case_has_flare_rule_generator(
    case_obj: Any, vendor_name: str = VENDOR_NAME
) -> bool:
    """True when any alert ``rule_generator`` is Flare-prefixed."""
    return any(
        is_flare_rule_generator(value, vendor_name)
        for value in alert_rule_generators(case_obj)
    )


def event_fields_match_flare(event_fields: dict[str, Any] | None) -> bool:
    """True when a flattened event map has Alert.Product / vendor = Flare."""
    if not event_fields:
        return False
    markers = set(_FLARE_MARKERS)
    markers.discard("")
    for key in _PRODUCT_FIELD_KEYS:
        if _marker_hit(event_fields.get(key), markers):
            return True
    # Ontology / UI label
    for key in ("Product", "Vendor", "device_product", "device_vendor", "product", "vendor"):
        if _marker_hit(event_fields.get(key), markers):
            return True
    return False


def is_flare_case_by_fields(
    case_obj: Any,
    event_field_maps: list[dict[str, Any]] | None = None,
) -> bool:
    """Field-based Flare detection (no tag filter).

    Order:
    1. ``INTEGRATION_NAME`` on products / Alert.Product / device_product
    2. Fallback: ``DEVICE_PRODUCT`` / ``PRODUCT_NAME`` / ``VENDOR_NAME`` on
       vendor/product fields (same values the connector packs)
    3. Optional flattened event maps (One Platform involvedEvents) — playbooks
       resolve ``[Alert.Product]`` from these when alert cards omit product.
    """
    if matches_integration_name(case_obj, INTEGRATION_NAME):
        return True
    if matches_vendor_product_fields(case_obj):
        return True
    for fields in event_field_maps or []:
        if event_fields_match_flare(fields):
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

    case_detail = _case_detail(case_obj)
    alerts = _case_alerts(case_obj)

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
    """Ungrouped layout: MD title, then ``Label: value`` lines from field mapping.

    Only mapping Labels are included (e.g. Parent UID, View in Flare). Packaged
    ``flare_uid`` / ``flare_url`` are not appended unless the event-type mapping
    emits an equivalent Label.
    """
    title = _title_from_fields(fields, fallback=fallback_title)
    labels = _labels_from_fields(fields)
    lines = [title, ""]
    for label, value in labels.items():
        lines.append(f"{label}: {value}")
    return "\n".join(lines).rstrip() + "\n"


def _field(fields: dict[str, Any], *keys: str) -> str:
    for key in keys:
        text = _nonempty(fields.get(key))
        if text:
            return text
    return ""


_ALERT_RULE_KEYS = (
    "alert_id",
    "alert_name",
    "alert_channel_id",
    "alert_channel_name",
    "alert_channel_type",
    "search_types",
    "risks",
)


def _has_fetch_via_alerts_fields(fields: dict[str, Any]) -> bool:
    """True when any Fetch Via Alerts stamp is present on the event fields."""
    return any(_nonempty(fields.get(key)) for key in _ALERT_RULE_KEYS)


def _merge_csv_values(*values: Any) -> str:
    """Join unique non-empty CSV tokens across values (order preserved)."""
    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        text = _nonempty(value)
        if not text:
            continue
        for part in text.split(","):
            token = part.strip()
            if not token:
                continue
            key = token.casefold()
            if key in seen:
                continue
            seen.add(key)
            ordered.append(token)
    return ", ".join(ordered)


def merge_fields_for_grouped(event_fields: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge event maps for a grouped case description.

    Shared case fields come from the first non-empty value. Alert-rule fields are
    collected across every event (Fetch Via Alerts stamps them per finding).
    """
    merged: dict[str, Any] = {}
    for candidate in event_fields:
        if not isinstance(candidate, dict) or not candidate:
            continue
        if not merged:
            merged = dict(candidate)
            continue
        for key, value in candidate.items():
            if key in _ALERT_RULE_KEYS:
                merged[key] = _merge_csv_values(merged.get(key), value)
                continue
            if not _nonempty(merged.get(key)) and _nonempty(value):
                merged[key] = value
    # Also pull alert-rule values that only exist on later maps when first was empty.
    if not merged:
        return {}
    for key in _ALERT_RULE_KEYS:
        if _nonempty(merged.get(key)):
            continue
        merged[key] = _merge_csv_values(
            *(candidate.get(key) for candidate in event_fields if isinstance(candidate, dict))
        )
    return merged


def build_grouped_description(alert_count: int, fields: dict[str, Any]) -> str:
    """Grouped case description: identifier header, event type, optional alert rules.

    The Alert Rules block is included only when Fetch Via Alerts stamps are present
    on the event fields (those fields are only packaged in that ingest mode).
    """
    monitored = _field(fields, "DestinationHostName", "hostname")
    ident_name = _field(fields, "identifier_name")
    ident_id = _field(fields, "identifier_id")
    severity = _field(fields, "severity", "sa_rule_severity")
    category = _field(fields, "event_type", "DeviceEventClassID", "category")
    count = max(int(alert_count or 0), 1)

    lines = [
        f"Monitored Identifier: {monitored}",
        f"Identifier Name: {ident_name}",
        f"Identifier ID: {ident_id}",
        f"Severity: {severity}",
        "",
        f"Alert Count: {count}",
        "",
        "Event Type:",
        category,
    ]
    if _has_fetch_via_alerts_fields(fields):
        lines.extend(
            [
                "",
                "Fetch Via Alerts: enabled at ingest",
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
        )
    return "\n".join(lines).rstrip() + "\n"


def build_case_description(
    *,
    grouped: bool,
    alert_count: int,
    event_fields: list[dict[str, Any]],
    fallback_title: str = "",
) -> str:
    """Choose grouped vs ungrouped text from the event field maps."""
    usable = [fields for fields in event_fields if isinstance(fields, dict) and fields]
    if not usable:
        return ""
    if grouped:
        return build_grouped_description(
            alert_count, merge_fields_for_grouped(usable)
        )
    return build_ungrouped_description(usable[0], fallback_title=fallback_title)


def _collect_alert_product_ids(case_obj: Any) -> list[str]:
    case_detail = _case_detail(case_obj)
    alerts = _case_alerts(case_obj)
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


def product_ids_from_flare_case(case_obj: Any) -> list[str]:
    """Stable product IDs for BaseSyncJob tracking (uids / alert identifiers)."""
    if not is_flare_case(case_obj):
        return []
    return _collect_alert_product_ids(case_obj)


def product_ids_from_flare_case_by_fields(
    case_obj: Any,
    event_field_maps: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Like ``product_ids_from_flare_case`` but field-based (no tag requirement).

    Uses ``INTEGRATION_NAME`` first, then vendor/product constants, then optional
    event field maps (``Alert.Product``).
    """
    if not is_flare_case_by_fields(case_obj, event_field_maps=event_field_maps):
        return []
    return _collect_alert_product_ids(case_obj)
