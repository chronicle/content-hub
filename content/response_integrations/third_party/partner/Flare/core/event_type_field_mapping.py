"""Map Flare Get Event JSON onto per-event_type display fields (Label -> value).

Field lists come from ``flare-metron-field-mapping``. Only those Labels are
emitted for each ``event_type``. Labels are included only when their JSON path
exists; present-but-empty/null values become ``""``; absent paths are omitted.
"""
from __future__ import annotations

import json
from typing import Any

# Listing classification flag -> display label (MD class/type tables).
_LISTING_CLASS_LABELS = (
    ("is_carding", "Carding"),
    ("is_bypass", "Bypass"),
    ("is_ident_fraud", "Identity fraud"),
    ("is_doc_fraud", "Document fraud"),
    ("is_phishing", "Phishing"),
    ("is_money_xfer", "Money transfer"),
    ("is_cashout", "Cash-out"),
    ("is_virt_currency", "Virtual currency"),
    ("is_hacking", "Hacking"),
    ("is_misc_financial", "Other financial"),
)
_LISTING_TYPE_LABELS = (
    ("is_guide", "Guide"),
    ("is_service", "Service"),
    ("is_software", "Software"),
    ("is_hardware", "Hardware"),
    ("is_data", "Data"),
)
_CC_INCLUDED_FLAGS = (
    ("has_cvv", "CVV"),
    ("has_date_of_birth", "Date of birth"),
    ("has_mother_maiden_name", "Mother's maiden name"),
    ("has_phone", "Phone"),
    ("has_pin", "PIN"),
    ("has_ssn", "SSN"),
    ("has_track_1", "Track 1"),
    ("has_vbv", "VBV"),
)
_LOOKALIKE_UPDATE_TYPES = {
    "domain_title",
    "domain_certificate",
    "domain_favicon",
    "domain_dns_records",
    "domain_ip_address",
    "domain_screenshot",
    "domain_whois_rdap",
}


def _as_dict(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip().startswith("{"):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return parsed
        except (TypeError, ValueError, json.JSONDecodeError):
            return {}
    return {}


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (dict, list)):
        return ""
    text = str(value).strip()
    return text


def _join(values: list[Any], sep: str = ", ") -> str:
    parts = [_text(item) for item in values]
    return sep.join(part for part in parts if part)


def _data(event: dict) -> dict:
    data = _as_dict(event.get("data"))
    if data:
        return data
    # Some Get Event wrappers nest the typed payload one level deeper.
    for wrapper_key in ("event", "activity", "result"):
        wrapped = _as_dict(event.get(wrapper_key))
        nested = _as_dict(wrapped.get("data"))
        if nested:
            return nested
    return {}


def _path(root: Any, *keys: str) -> Any:
    current = root
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _path_has(root: Any, *keys: str) -> bool:
    """True when every key in the path exists (value may still be null/empty)."""
    current = root
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return False
        current = current[key]
    return True


def _has(obj: Any, key: str) -> bool:
    return isinstance(obj, dict) and key in obj


def _dig(event: dict, *keys: str) -> Any:
    """Resolve a data path from nested dicts or dotted/flattened fallbacks."""
    data = _data(event)
    nested = _path(data, *keys)
    if nested not in (None, ""):
        return nested
    if keys:
        dotted = data.get(".".join(keys))
        if dotted not in (None, ""):
            return dotted
        flat = event.get("data_" + "_".join(keys))
        if flat not in (None, ""):
            return flat
        top_dotted = event.get("data." + ".".join(keys))
        if top_dotted not in (None, ""):
            return top_dotted
    return nested


def _data_has(event: dict, *keys: str) -> bool:
    """True when the data path (or a flattened fallback key) exists on the event."""
    data = _data(event)
    if _path_has(data, *keys):
        return True
    if not keys:
        return False
    dotted = ".".join(keys)
    if dotted in data:
        return True
    if f"data_{'_'.join(keys)}" in event:
        return True
    if f"data.{dotted}" in event:
        return True
    return False


def _data_text(event: dict, *keys: str) -> str:
    return _text(_dig(event, *keys))


def _put_key(out: dict[str, str], label: str, obj: Any, key: str) -> None:
    """Set Label from ``obj[key]`` only when ``key`` exists on ``obj``."""
    if not _has(obj, key):
        return
    out[label] = _text(obj[key])


def _put_data(out: dict[str, str], label: str, event: dict, *keys: str) -> None:
    """Set Label from a data.* path only when that path exists."""
    if not _data_has(event, *keys):
        return
    out[label] = _data_text(event, *keys)


def _put_items(out: dict[str, str], label: str, items: list[dict], key: str) -> None:
    """Set Label from expand items only when at least one item has ``key``."""
    if not any(_has(item, key) for item in items):
        return
    out[label] = _items_field(items, key)


def _put_combine(
    out: dict[str, str],
    label: str,
    obj: Any,
    *keys: str,
    sep: str = " ",
) -> None:
    """Set a combined Label when any of the listed keys exist on ``obj``."""
    if not isinstance(obj, dict) or not any(key in obj for key in keys):
        return
    out[label] = _combine(*(obj.get(key) for key in keys), sep=sep)


def _put_join(out: dict[str, str], label: str, obj: Any, key: str) -> None:
    if not _has(obj, key):
        return
    out[label] = _join(_as_list(obj[key]))


def _highlight_has(event: dict, *names: str) -> bool:
    highlights = _as_dict(event.get("highlights"))
    for name in names:
        for key in (name, f"{name}.specchar", f"{name}.with_term_vector"):
            if key in highlights:
                return True
    return False


def _highlight_text(event: dict, *names: str) -> str:
    """First highlight snippet for the given field names (marks stripped)."""
    highlights = _as_dict(event.get("highlights"))
    for name in names:
        for key in (name, f"{name}.specchar", f"{name}.with_term_vector"):
            raw = highlights.get(key)
            values = _as_list(raw)
            for item in values:
                text = _text(item)
                if text:
                    return (
                        text.replace("<mark>", "")
                        .replace("</mark>", "")
                        .replace("<MARK>", "")
                        .replace("</MARK>", "")
                    )
    return ""

def _combine(*parts: Any, sep: str = " ") -> str:
    texts = [_text(part) for part in parts]
    texts = [part for part in texts if part]
    return sep.join(texts)


def _true_flag_labels(flags: dict, mapping: tuple[tuple[str, str], ...]) -> str:
    labels = [label for key, label in mapping if flags.get(key) is True]
    return _join(labels)


def _hostname_from_hardware(hardware: Any) -> str:
    for item in _as_list(hardware):
        text = _text(item)
        if text.upper().startswith("HOSTNAME:"):
            return text.split(":", 1)[1].strip()
    return ""


def _expand_items(event: dict, field: str) -> list[dict]:
    """Items from an Expand response stamped on the event, if present."""
    for root in (
        event.get(field),
        _data(event).get(field),
        _as_dict(event.get("_flare_expand")).get(field),
        _as_dict(event.get("expand")).get(field),
    ):
        if isinstance(root, dict) and isinstance(root.get("items"), list):
            return [item for item in root["items"] if isinstance(item, dict)]
        if isinstance(root, list):
            return [item for item in root if isinstance(item, dict)]
    return []


def _items_field(items: list[dict], key: str) -> str:
    return _join([item.get(key) for item in items])


def _parent_data(event: dict) -> dict:
    for key in ("parent", "_parent", "parent_event"):
        parent = event.get(key)
        if isinstance(parent, dict):
            data = _as_dict(parent.get("data"))
            return data or parent
    return _as_dict(_data(event).get("parent"))


def _kv_list(mapping: dict) -> str:
    if not mapping:
        return ""
    lines = []
    for key, value in mapping.items():
        if isinstance(value, (dict, list)):
            try:
                rendered = json.dumps(value, ensure_ascii=False, sort_keys=True)
            except (TypeError, ValueError):
                rendered = str(value)
            lines.append(f"{key}: {rendered}")
            continue
        text = _text(value)
        if text:
            lines.append(f"{key}: {text}")
        else:
            lines.append(f"{key}:")
    return "\n".join(lines)


def normalize_event_type(event_type: str | None) -> str:
    """Map feed categories to Get Event types used by Label mappers.

    Search feed uses ``domain``; Get Event returns ``lookalike`` or
    ``domain_*`` update types. Always prefer an explicit Get Event type.
    """
    raw = str(event_type or "").strip()
    if not raw:
        return ""
    if raw in _LOOKALIKE_UPDATE_TYPES or raw == "lookalike":
        return raw
    # Feed filter value for lookalike domains.
    if raw == "domain":
        return "lookalike"
    return raw


def _empty(labels: tuple[str, ...] = ()) -> dict[str, str]:
    """Start a Label map. Labels are added only when their JSON path exists."""
    return {}


def _leaked_credential(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Identity",
            "Password or hash",
            "Source",
            "Imported into Flare",
            "Source ID",
        )
    )
    source = _as_dict(_dig(event, "source"))
    _put_data(out, "Identity", event, "identity_name")
    _put_data(out, "Password or hash", event, "password")
    _put_key(out, "Source", source, "name")
    _put_data(out, "Imported into Flare", event, "imported_at")
    _put_key(out, "Source ID", source, "id")
    return out


def _valid_like_credential(event: dict) -> dict[str, str]:
    out = _empty(("Identity", "Credential hash", "IdP integration ID"))
    data = _data(event)
    _put_key(out, "Identity", data, "identity_name")
    _put_key(out, "Credential hash", data, "credential_hash")
    _put_key(out, "IdP integration ID", data, "tenant_integration_id")
    return out


def _mitigated_credential(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Identity",
            "Action taken by IdP (raw value)",
            "Credential hash",
            "IdP integration ID",
        )
    )
    data = _data(event)
    _put_key(out, "Identity", data, "identity_name")
    _put_key(out, "Action taken by IdP (raw value)", data, "mitigation_action")
    _put_key(out, "Credential hash", data, "credential_hash")
    _put_key(out, "IdP integration ID", data, "tenant_integration_id")
    return out


def _stealer_log(event: dict) -> dict[str, str]:
    labels = (
        "Malware family",
        "Infected at",
        "Device user",
        "Site URL (text, not a link)",
        "Username",
        "Password",
        "App",
        "Domain",
        "Name",
        "Value",
        "Expires",
        "Hostname",
        "IP address",
        "Country",
        "Operating system",
        "Antivirus",
        "Ran with admin rights",
        "Malware file path",
    )
    out = _empty(labels)
    data = _data(event)
    malware = _as_dict(data.get("malware_information"))
    victim = _as_dict(data.get("victim_information"))
    _put_key(out, "Malware family", malware, "malware_family")
    _put_key(out, "Infected at", malware, "infected_at")
    _put_key(out, "Device user", victim, "username")

    credentials = _expand_items(event, "credentials")
    _put_items(out, "Site URL (text, not a link)", credentials, "url")
    _put_items(out, "Username", credentials, "username")
    _put_items(out, "Password", credentials, "password")
    _put_items(out, "App", credentials, "application")

    cookies = _expand_items(event, "cookies")
    _put_items(out, "Domain", cookies, "host_key")
    _put_items(out, "Name", cookies, "name")
    _put_items(out, "Value", cookies, "value")
    _put_items(out, "Expires", cookies, "expires_utc")

    if _has(victim, "hardware"):
        hostname = _hostname_from_hardware(victim.get("hardware"))
        if hostname:
            out["Hostname"] = hostname

    _put_key(out, "IP address", victim, "ip_address")
    _put_key(out, "Country", victim, "country_code")
    _put_key(out, "Operating system", victim, "os")
    _put_join(out, "Antivirus", victim, "anti_viruses")
    _put_key(out, "Ran with admin rights", victim, "process_elevation")
    _put_key(out, "Malware file path", malware, "file_location")
    return out


def _bot(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Listing name",
            "Price",
            "Listing URL (text, not a link)",
            "Malware installed at",
            "Country",
            "Operating system",
            "Internet provider",
            "Location",
            "Seller ID",
        )
    )
    data = _data(event)
    victim = _as_dict(data.get("victim_information"))
    actor = _as_dict(data.get("actor"))
    _put_key(out, "Listing name", data, "name")
    _put_combine(out, "Price", data, "price", "currency")
    _put_key(out, "Listing URL (text, not a link)", data, "url")
    _put_key(out, "Malware installed at", victim, "installed_at")
    _put_key(out, "Country", victim, "country_code")
    _put_key(out, "Operating system", victim, "os")
    _put_key(out, "Internet provider", victim, "isp")
    _put_key(out, "Location", victim, "location")
    _put_key(out, "Seller ID", actor, "id")
    return out


def _ransomleak(event: dict) -> dict[str, str]:
    labels = (
        "Victim organization",
        "Victim domain",
        "Other victim domains",
        "Industry",
        "Employees",
        "Country",
        "Post title",
        "Leak post URL (text, not a link)",
        "Post content (plain text)",
        "Associated event",
        "Created",
        "Files",
        "View in Flare (link)",
        "File path",
        "Size (KB, MB or GB)",
        "File date",
    )
    out = _empty(labels)
    data = _data(event)
    victim = _as_dict(data.get("victim_information"))
    _put_key(out, "Victim organization", victim, "name")
    _put_key(out, "Victim domain", victim, "domain")
    _put_join(out, "Other victim domains", victim, "alternative_domains")
    _put_key(out, "Industry", victim, "industry")
    _put_key(out, "Employees", victim, "employee_count")
    _put_key(out, "Country", victim, "country")
    _put_key(out, "Post title", data, "title")
    _put_key(out, "Leak post URL (text, not a link)", data, "url")
    _put_key(out, "Post content (plain text)", data, "content")

    associated = _expand_items(event, "associated_events")
    _put_items(out, "Associated event", associated, "title")
    created_vals = [
        _path(item, "metadata", "estimated_created_at")
        for item in associated
        if _path_has(item, "metadata", "estimated_created_at")
    ]
    if created_vals:
        out["Created"] = _join(created_vals)
    flare_urls = [
        _path(item, "metadata", "flare_url")
        for item in associated
        if _path_has(item, "metadata", "flare_url")
    ]
    if flare_urls:
        out["View in Flare (link)"] = _join(flare_urls)

    leaked_files = _expand_items(event, "leaked_files")
    files_root = None
    for root in (
        event.get("leaked_files"),
        data.get("leaked_files"),
        _as_dict(event.get("_flare_expand")).get("leaked_files"),
    ):
        if isinstance(root, dict):
            files_root = root
            break
    if files_root is not None and "total_count" in files_root:
        _put_key(out, "Files", files_root, "total_count")
    _put_items(out, "File path", leaked_files, "filepath")
    _put_items(out, "Size (KB, MB or GB)", leaked_files, "size")
    _put_items(out, "File date", leaked_files, "created_at")
    return out


def _credit_card(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Cardholder",
            "BIN",
            "Card brand",
            "Issuing bank",
            "Expires (MM/YYYY)",
            "Issuing country",
            "State code",
            "Postal code",
            "Data included in the leak",
        )
    )
    data = _data(event)
    _put_key(out, "Cardholder", data, "owner")
    _put_key(out, "BIN", data, "bin")
    _put_key(out, "Card brand", data, "brand")
    _put_key(out, "Issuing bank", data, "bank")
    _put_key(out, "Expires (MM/YYYY)", data, "expiration")
    _put_key(out, "Issuing country", data, "country")
    _put_key(out, "State code", data, "state_code")
    _put_key(out, "Postal code", data, "zip")
    if any(key in data for key, _label in _CC_INCLUDED_FLAGS):
        out["Data included in the leak"] = _true_flag_labels(data, _CC_INCLUDED_FLAGS)
    return out


def _forum_post(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Post content",
            "Author",
            "Topic",
            "Forum section",
            "Posted at",
            "Post URL (text)",
            "Category",
            "Author ID",
            "Topic ID",
        )
    )
    actor = _as_dict(_dig(event, "actor"))
    context = _as_dict(_dig(event, "context"))
    if _data_has(event, "content") or _highlight_has(event, "content", "description"):
        out["Post content"] = _data_text(event, "content") or _highlight_text(
            event, "content", "description"
        )
    _put_key(out, "Author", actor, "name")
    _put_key(out, "Topic", context, "topic_title")
    _put_key(out, "Forum section", context, "category_path_name")
    _put_data(out, "Posted at", event, "posted_at")
    _put_data(out, "Post URL (text)", event, "url")
    _put_key(out, "Category", context, "category_name")
    _put_key(out, "Author ID", actor, "id")
    _put_key(out, "Topic ID", context, "topic_id")
    return out


def _forum_topic(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "First post",
            "Author",
            "Category",
            "Tags",
            "Created at",
            "Last reply at",
            "Topic URL (text)",
            "Author ID",
        )
    )
    data = _data(event)
    actor = _as_dict(data.get("actor"))
    _put_key(out, "First post", data, "first_post_preview")
    _put_key(out, "Author", actor, "name")
    _put_key(out, "Category", data, "category_name")
    _put_join(out, "Tags", data, "tags")
    _put_key(out, "Created at", data, "posted_at")
    _put_key(out, "Last reply at", data, "last_reply_at")
    _put_key(out, "Topic URL (text)", data, "url")
    _put_key(out, "Author ID", actor, "id")
    return out


def _forum_profile(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Username",
            "Rank",
            "Posts",
            "Registered at",
            "Last active at",
            "Profile URL (text)",
            "Actor name",
            "Actor ID",
        )
    )
    data = _data(event)
    actor = _as_dict(data.get("actor"))
    _put_key(out, "Username", data, "username")
    _put_key(out, "Rank", data, "title")
    _put_key(out, "Posts", data, "posts_count")
    _put_key(out, "Registered at", data, "registered_at")
    _put_key(out, "Last active at", data, "last_active_at")
    _put_key(out, "Profile URL (text)", data, "url")
    _put_key(out, "Actor name", actor, "name")
    _put_key(out, "Actor ID", actor, "id")
    return out


def _seller(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Seller description",
            "Seller",
            "Rating",
            "Transactions",
            "Seller since",
            "Last active at",
            "Seller URL (text)",
            "Actor name",
            "Actor ID",
        )
    )
    data = _data(event)
    actor = _as_dict(data.get("actor"))
    _put_key(out, "Seller description", data, "about")
    _put_key(out, "Seller", data, "username")
    if "rating" in data or "ratings_count" in data:
        rating = _text(data.get("rating"))
        ratings_count = _text(data.get("ratings_count"))
        if rating and ratings_count:
            out["Rating"] = f"{rating} ({ratings_count} ratings)"
        elif rating:
            out["Rating"] = rating
        elif ratings_count:
            out["Rating"] = f"({ratings_count} ratings)"
        else:
            out["Rating"] = ""
    _put_key(out, "Transactions", data, "transactions_count")
    _put_key(out, "Seller since", data, "created_at")
    _put_key(out, "Last active at", data, "last_active_at")
    _put_key(out, "Seller URL (text)", data, "url")
    _put_key(out, "Actor name", actor, "name")
    _put_key(out, "Actor ID", actor, "id")
    return out


def _listing(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Description",
            "Classified as",
            "Listing type",
            "Price",
            "Seller",
            "Market category",
            "In stock",
            "Escrow required",
            "Listing URL (text)",
            "Ships from",
            "Ships to",
            "Seller ID",
        )
    )
    data = _data(event)
    actor = _as_dict(_dig(event, "actor"))
    context = _as_dict(_dig(event, "context"))
    classification = _as_dict(_dig(event, "classification"))
    if _data_has(event, "content") or _highlight_has(event, "description", "content"):
        out["Description"] = _data_text(event, "content") or _highlight_text(
            event, "description", "content"
        )
    if _has(classification, "classes"):
        out["Classified as"] = _true_flag_labels(
            _as_dict(classification.get("classes")), _LISTING_CLASS_LABELS
        )
    if _has(classification, "types"):
        out["Listing type"] = _true_flag_labels(
            _as_dict(classification.get("types")), _LISTING_TYPE_LABELS
        )
    _put_combine(out, "Price", data, "price", "currency")
    _put_key(out, "Seller", actor, "name")
    _put_key(out, "Market category", context, "category_name")
    _put_data(out, "In stock", event, "stock_count")
    if _data_has(event, "escrow"):
        out["Escrow required"] = _text(_dig(event, "escrow"))
    _put_data(out, "Listing URL (text)", event, "url")
    _put_join(out, "Ships from", data, "ship_from")
    _put_join(out, "Ships to", data, "ship_to")
    _put_key(out, "Seller ID", actor, "id")
    return out


def _chat_message(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Message",
            "Author",
            "Channel or group",
            "Posted at",
            "Forwarded",
            "Forwarded from",
            "Forwarded message time",
            "Parent UID",
            "Author ID",
            "Conversation ID",
        )
    )
    actor = _as_dict(_dig(event, "actor"))
    context = _as_dict(_dig(event, "context"))
    forward_info = _as_dict(_dig(event, "forward_info"))
    parent_context = _as_dict(_dig(event, "parent_context"))
    if _data_has(event, "content") or _highlight_has(event, "message", "content"):
        out["Message"] = _data_text(event, "content") or _highlight_text(
            event, "message", "content"
        )
    if _has(actor, "name") or _data_has(event, "actor", "name"):
        out["Author"] = _text(actor.get("name")) or _data_text(event, "actor", "name")
    if _has(context, "conversation_name") or _data_has(
        event, "context", "conversation_name"
    ):
        out["Channel or group"] = _text(
            context.get("conversation_name")
        ) or _data_text(event, "context", "conversation_name")
    _put_data(out, "Posted at", event, "posted_at")
    if _data_has(event, "was_forwarded"):
        was_forwarded_raw = _dig(event, "was_forwarded")
        out["Forwarded"] = _text(was_forwarded_raw)
        was_forwarded = was_forwarded_raw is True or _text(
            was_forwarded_raw
        ).lower() in {"yes", "true", "1"}
        if was_forwarded and (
            _has(forward_info, "forwarded_from_username")
            or _data_has(event, "forward_info", "forwarded_from_username")
        ):
            out["Forwarded from"] = _text(
                forward_info.get("forwarded_from_username")
            ) or _data_text(event, "forward_info", "forwarded_from_username")
    if _has(forward_info, "forwarded_message_time") or _data_has(
        event, "forward_info", "forwarded_message_time"
    ):
        out["Forwarded message time"] = _text(
            forward_info.get("forwarded_message_time")
        ) or _data_text(event, "forward_info", "forwarded_message_time")
    if _has(parent_context, "parent_uid") or _data_has(
        event, "parent_context", "parent_uid"
    ):
        out["Parent UID"] = _text(parent_context.get("parent_uid")) or _data_text(
            event, "parent_context", "parent_uid"
        )
    if _has(actor, "id") or _data_has(event, "actor", "id"):
        out["Author ID"] = _text(actor.get("id")) or _data_text(event, "actor", "id")
    if _has(context, "conversation_id") or _data_has(
        event, "context", "conversation_id"
    ):
        out["Conversation ID"] = _text(
            context.get("conversation_id")
        ) or _data_text(event, "context", "conversation_id")
    return out

def _blog_post(event: dict) -> dict[str, str]:
    out = _empty(("Posted at", "Post URL (text)", "Post content"))
    data = _data(event)
    _put_key(out, "Posted at", data, "posted_at")
    _put_key(out, "Post URL (text)", data, "url")
    _put_key(out, "Post content", data, "content")
    return out


def _paste(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Paste content (in full)",
            "Author",
            "Expires at",
            "Paste URL (text, not a link)",
            "Syntax",
            "Author ID",
        )
    )
    data = _data(event)
    actor = _as_dict(data.get("actor"))
    _put_key(out, "Paste content (in full)", data, "content")
    _put_key(out, "Author", actor, "name")
    _put_key(out, "Expires at", data, "expires_at")
    _put_key(out, "Paste URL (text, not a link)", data, "url")
    _put_key(out, "Syntax", data, "syntax")
    _put_key(out, "Author ID", actor, "id")
    return out


def _driller_source_code(event: dict) -> dict[str, str]:
    labels = (
        "Repository",
        "File or resource",
        "Source URL",
        "Secrets detected",
        "Secret type",
        "Severity (1 to 5)",
        "Secret (as shown in Flare)",
        "Secret hash",
        "Author",
        "Commit, kind",
        "Created at",
        "Code (monospace)",
        "Author ID",
    )
    out = _empty(labels)
    data = _data(event)
    actor = _as_dict(data.get("actor"))
    _put_key(out, "Repository", data, "repository")
    _put_key(out, "File or resource", data, "title")
    _put_key(out, "Source URL", data, "url")
    _put_key(out, "Secrets detected", data, "contains_secrets")

    secrets = _expand_items(event, "secrets")
    _put_items(out, "Secret type", secrets, "secret_type")
    _put_items(out, "Severity (1 to 5)", secrets, "secret_severity")
    _put_items(out, "Secret (as shown in Flare)", secrets, "obfuscated_content")
    _put_items(out, "Secret hash", secrets, "secret_hash")

    _put_key(out, "Author", actor, "name")
    _put_combine(out, "Commit, kind", data, "sha", "type", sep=", ")
    _put_key(out, "Created at", data, "created_at")
    _put_key(out, "Code (monospace)", data, "content")
    _put_key(out, "Author ID", actor, "id")
    return out


def _source_code_secret(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Secret type",
            "Repository",
            "File or resource",
            "Lines",
            "Source URL",
            "Code (monospace)",
            "Author",
            "Commit",
            "Created at",
        )
    )
    data = _data(event)
    parent = _parent_data(event)
    parent_actor = _as_dict(parent.get("actor"))
    position = _as_dict(data.get("position"))
    _put_key(out, "Secret type", data, "type")
    _put_key(out, "Repository", parent, "repository")
    _put_key(out, "File or resource", parent, "title")
    if _has(position, "start_line") or _has(position, "end_line"):
        start_line = _text(position.get("start_line"))
        end_line = _text(position.get("end_line"))
        if start_line and end_line:
            out["Lines"] = f"{start_line} to {end_line}"
        else:
            out["Lines"] = start_line or end_line
    _put_key(out, "Source URL", parent, "url")
    _put_key(out, "Code (monospace)", parent, "content")
    _put_key(out, "Author", parent_actor, "name")
    _put_key(out, "Commit", parent, "sha")
    _put_key(out, "Created at", parent, "created_at")
    return out


def _driller_forum_post(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Post content",
            "Site",
            "Question",
            "Author",
            "Posted at",
            "Post URL",
            "Topic ID",
            "Author ID",
        )
    )
    data = _data(event)
    actor = _as_dict(data.get("actor"))
    _put_key(out, "Post content", data, "content")
    _put_key(out, "Site", data, "site")
    _put_key(out, "Question", data, "topic_title")
    _put_key(out, "Author", actor, "name")
    _put_key(out, "Posted at", data, "created_at")
    _put_key(out, "Post URL", data, "url")
    _put_key(out, "Topic ID", data, "topic_id")
    _put_key(out, "Author ID", actor, "id")
    return out


def _driller_forum_topic(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Site",
            "Tags",
            "Author",
            "Posted at",
            "Question URL",
            "Author ID",
        )
    )
    data = _data(event)
    actor = _as_dict(data.get("actor"))
    _put_key(out, "Site", data, "site")
    _put_join(out, "Tags", data, "tags")
    _put_key(out, "Author", actor, "name")
    _put_key(out, "Posted at", data, "created_at")
    _put_key(out, "Question URL", data, "url")
    _put_key(out, "Author ID", actor, "id")
    return out


def _driller_google(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Resource URL",
            "Host",
            "File name, type",
            "Search query",
            "Extracted content",
            "Browser URL",
            "Search URL",
        )
    )
    data = _data(event)
    _put_key(out, "Resource URL", data, "url")
    _put_key(out, "Host", data, "host")
    if "filename" in data or "filetypes" in data:
        out["File name, type"] = _combine(
            data.get("filename"),
            _join(_as_list(data.get("filetypes"))),
            sep=", ",
        )
    _put_key(out, "Search query", data, "search_query")
    _put_key(out, "Extracted content", data, "content")
    _put_key(out, "Browser URL", data, "browser_url")
    _put_key(out, "Search URL", data, "search_url")
    return out


def _social_media_account(event: dict) -> dict[str, str]:
    out = _empty(("Username", "Platform", "Profile URL"))
    data = _data(event)
    _put_key(out, "Username", data, "username")
    _put_key(out, "Platform", data, "site")
    _put_key(out, "Profile URL", data, "url")
    return out


def _lookalike(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Lookalike domain (text, not a link)",
            "Imitates",
            "Registered at",
            "Certificate issuer",
            "Certificate subject",
            "Feed",
            "Certificate data",
        )
    )
    data = _data(event)
    _put_data(out, "Lookalike domain (text, not a link)", event, "domain")
    _put_join(out, "Imitates", data, "identifier_domains")
    _put_data(out, "Registered at", event, "registered_at")
    _put_data(out, "Certificate issuer", event, "issuer")
    _put_data(out, "Certificate subject", event, "subject")
    _put_data(out, "Feed", event, "feed")
    if "cert_data" in data:
        cert_data = data.get("cert_data")
        if isinstance(cert_data, dict):
            out["Certificate data"] = _kv_list(cert_data)
        else:
            out["Certificate data"] = _text(cert_data)
    return out


def _lookalike_update(event: dict) -> dict[str, str]:
    """Every key under data; value as returned (empty string when missing)."""
    data = _data(event)
    out: dict[str, str] = {}
    for key, value in data.items():
        if isinstance(value, dict):
            out[str(key)] = _kv_list(value)
        elif isinstance(value, list):
            out[str(key)] = _join(value)
        else:
            out[str(key)] = _text(value)
    return out


def _service(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "IP address, port",
            "Protocol",
            "Product",
            "Hostname",
            "Network owner, ASN",
            "Country",
            "Service URL (text)",
            "Service response (monospace)",
            "Possible vulnerabilities (CVE, plain text)",
        )
    )
    data = _data(event)
    if _data_has(event, "ip_address") or _data_has(event, "port"):
        out["IP address, port"] = _combine(
            _dig(event, "ip_address"), _dig(event, "port"), sep=", "
        )
    _put_data(out, "Protocol", event, "service")
    _put_data(out, "Product", event, "product")
    _put_data(out, "Hostname", event, "hostname")
    if _data_has(event, "organization") or _data_has(event, "asn"):
        out["Network owner, ASN"] = _combine(
            _dig(event, "organization"), _dig(event, "asn"), sep=", "
        )
    _put_data(out, "Country", event, "country_code")
    _put_data(out, "Service URL (text)", event, "url")
    _put_data(out, "Service response (monospace)", event, "content")
    if "vulnerabilities" in data:
        out["Possible vulnerabilities (CVE, plain text)"] = _join(
            _as_list(data.get("vulnerabilities"))
        )
    return out


def _bucket(event: dict) -> dict[str, str]:
    out = _empty(("Bucket host", "Provider", "Bucket URL (text)"))
    data = _data(event)
    bucket = _as_dict(data.get("bucket"))
    _put_key(out, "Bucket host", bucket, "host")
    _put_key(out, "Provider", bucket, "provider")
    _put_key(out, "Bucket URL (text)", data, "url")
    return out


def _bucket_object(event: dict) -> dict[str, str]:
    out = _empty(("File URL (text)", "Bucket host", "Provider"))
    data = _data(event)
    bucket = _as_dict(data.get("bucket"))
    _put_key(out, "File URL (text)", data, "url")
    _put_key(out, "Bucket host", bucket, "host")
    _put_key(out, "Provider", bucket, "provider")
    return out


def _docker_repository(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Repository URL",
            "Pulls",
            "Stars",
            "Last updated at",
            "Created at",
            "Collaborators",
            "Last modified at",
        )
    )
    data = _data(event)
    _put_key(out, "Repository URL", data, "url")
    _put_key(out, "Pulls", data, "pull_count")
    _put_key(out, "Stars", data, "star_count")
    _put_key(out, "Last updated at", data, "last_updated_at")
    _put_key(out, "Created at", data, "registered_at")
    _put_key(out, "Collaborators", data, "collaborator_count")
    _put_key(out, "Last modified at", data, "last_modified_at")
    return out


def _docker_image(event: dict) -> dict[str, str]:
    out = _empty(
        (
            "Tags",
            "Digest",
            "Platform",
            "Last pushed at",
            "Image content: manifest or description",
            "Last pulled at",
        )
    )
    data = _data(event)
    if "tags" in data:
        tag_parts = []
        for tag in _as_list(data.get("tags")):
            if not isinstance(tag, dict):
                continue
            repo = _text(tag.get("repository_name"))
            name = _text(tag.get("name"))
            if repo and name:
                tag_parts.append(f"{repo}:{name}")
            elif name:
                tag_parts.append(name)
            elif repo:
                tag_parts.append(repo)
        out["Tags"] = _join(tag_parts)
    _put_key(out, "Digest", data, "digest")
    _put_combine(out, "Platform", data, "os", "architecture", sep="/")
    _put_key(out, "Last pushed at", data, "last_pushed_at")
    _put_key(out, "Image content: manifest or description", data, "content")
    _put_key(out, "Last pulled at", data, "last_pulled_at")
    return out


def _experimental(event: dict) -> dict[str, str]:
    out = _empty(("Content (plain text)", "Source", "URL (text)", "Attributes"))
    data = _data(event)
    _put_key(out, "Content (plain text)", data, "content")
    _put_key(out, "Source", data, "source")
    _put_key(out, "URL (text)", data, "url")
    if "attributes" in data:
        attributes = data.get("attributes")
        if isinstance(attributes, dict):
            out["Attributes"] = _kv_list(attributes)
        else:
            out["Attributes"] = _text(attributes)
    return out


_MAPPERS = {
    "leaked_credential": _leaked_credential,
    "valid_credential": _valid_like_credential,
    "invalid_credential": _valid_like_credential,
    "mitigated_credential": _mitigated_credential,
    "stealer_log": _stealer_log,
    "bot": _bot,
    "ransomleak": _ransomleak,
    "cc": _credit_card,
    "forum_post": _forum_post,
    "forum_topic": _forum_topic,
    "forum_profile": _forum_profile,
    "seller": _seller,
    "listing": _listing,
    "chat_message": _chat_message,
    "blog_post": _blog_post,
    "paste": _paste,
    "driller_source_code": _driller_source_code,
    "driller": _driller_source_code,
    "source_code_secret": _source_code_secret,
    "driller_forum_post": _driller_forum_post,
    "driller_forum_topic": _driller_forum_topic,
    "driller_google": _driller_google,
    "social_media_account": _social_media_account,
    "lookalike": _lookalike,
    # Search feed category for lookalike domains (Get Event uses lookalike).
    "domain": _lookalike,
    "service": _service,
    "bucket": _bucket,
    "bucket_object": _bucket_object,
    "docker_repository": _docker_repository,
    "docker_image": _docker_image,
    "experimental": _experimental,
}


def map_event_type_fields(event: dict, event_type: str | None = None) -> dict[str, str]:
    """Return Label -> value for the event's type.

    Labels are included only when their mapped JSON path exists. Present-but-null
    or empty values become ``""``. Absent paths are omitted from the result.
    """
    source_type = (event_type or "").strip()
    if not source_type:
        meta = _as_dict(event.get("metadata"))
        # Prefer event_type / metadata.type. Never use data.type — that is the
        # resource/secret kind on source-code events, not the event category.
        source_type = str(
            event.get("event_type") or meta.get("type") or ""
        ).strip()
    source_type = normalize_event_type(source_type)
    if source_type in _LOOKALIKE_UPDATE_TYPES:
        return _lookalike_update(event)
    mapper = _MAPPERS.get(source_type)
    if mapper is None:
        return {}
    return mapper(event)