"""Map Flare Get Event JSON onto per-event_type display fields (Label -> value).

Field lists come from ``flare-metron-field-mapping``. Only those Labels are
emitted for each ``event_type``. Missing or empty JSON paths become ``""``.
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


def _data_text(event: dict, *keys: str) -> str:
    return _text(_dig(event, *keys))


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


def _empty(labels: tuple[str, ...]) -> dict[str, str]:
    return {label: "" for label in labels}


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
    out["Identity"] = _data_text(event, "identity_name")
    out["Password or hash"] = _data_text(event, "password")
    out["Source"] = _text(source.get("name"))
    out["Imported into Flare"] = _data_text(event, "imported_at")
    out["Source ID"] = _text(source.get("id"))
    return out


def _valid_like_credential(event: dict) -> dict[str, str]:
    out = _empty(("Identity", "Credential hash", "IdP integration ID"))
    data = _data(event)
    out["Identity"] = _text(data.get("identity_name"))
    out["Credential hash"] = _text(data.get("credential_hash"))
    out["IdP integration ID"] = _text(data.get("tenant_integration_id"))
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
    out["Identity"] = _text(data.get("identity_name"))
    out["Action taken by IdP (raw value)"] = _text(data.get("mitigation_action"))
    out["Credential hash"] = _text(data.get("credential_hash"))
    out["IdP integration ID"] = _text(data.get("tenant_integration_id"))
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
    out["Malware family"] = _text(malware.get("malware_family"))
    out["Infected at"] = _text(malware.get("infected_at"))
    out["Device user"] = _text(victim.get("username"))

    credentials = _expand_items(event, "credentials")
    out["Site URL (text, not a link)"] = _items_field(credentials, "url")
    out["Username"] = _items_field(credentials, "username")
    out["Password"] = _items_field(credentials, "password")
    out["App"] = _items_field(credentials, "application")

    cookies = _expand_items(event, "cookies")
    out["Domain"] = _items_field(cookies, "host_key")
    out["Name"] = _items_field(cookies, "name")
    out["Value"] = _items_field(cookies, "value")
    out["Expires"] = _items_field(cookies, "expires_utc")

    hostname = _hostname_from_hardware(victim.get("hardware"))
    if hostname:
        out["Hostname"] = hostname
    else:
        # MD: hide if none — omit the key when there is no HOSTNAME entry.
        out.pop("Hostname", None)

    out["IP address"] = _text(victim.get("ip_address"))
    out["Country"] = _text(victim.get("country_code"))
    out["Operating system"] = _text(victim.get("os"))
    out["Antivirus"] = _join(_as_list(victim.get("anti_viruses")))
    out["Ran with admin rights"] = _text(victim.get("process_elevation"))
    out["Malware file path"] = _text(malware.get("file_location"))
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
    out["Listing name"] = _text(data.get("name"))
    out["Price"] = _combine(data.get("price"), data.get("currency"))
    out["Listing URL (text, not a link)"] = _text(data.get("url"))
    out["Malware installed at"] = _text(victim.get("installed_at"))
    out["Country"] = _text(victim.get("country_code"))
    out["Operating system"] = _text(victim.get("os"))
    out["Internet provider"] = _text(victim.get("isp"))
    out["Location"] = _text(victim.get("location"))
    out["Seller ID"] = _text(actor.get("id"))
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
    out["Victim organization"] = _text(victim.get("name"))
    out["Victim domain"] = _text(victim.get("domain"))
    out["Other victim domains"] = _join(_as_list(victim.get("alternative_domains")))
    out["Industry"] = _text(victim.get("industry"))
    out["Employees"] = _text(victim.get("employee_count"))
    out["Country"] = _text(victim.get("country"))
    out["Post title"] = _text(data.get("title"))
    out["Leak post URL (text, not a link)"] = _text(data.get("url"))
    out["Post content (plain text)"] = _text(data.get("content"))

    associated = _expand_items(event, "associated_events")
    out["Associated event"] = _items_field(associated, "title")
    out["Created"] = _join(
        [_path(item, "metadata", "estimated_created_at") for item in associated]
    )
    out["View in Flare (link)"] = _join(
        [_path(item, "metadata", "flare_url") for item in associated]
    )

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
        out["Files"] = _text(files_root.get("total_count"))
    out["File path"] = _items_field(leaked_files, "filepath")
    out["Size (KB, MB or GB)"] = _items_field(leaked_files, "size")
    out["File date"] = _items_field(leaked_files, "created_at")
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
    out["Cardholder"] = _text(data.get("owner"))
    out["BIN"] = _text(data.get("bin"))
    out["Card brand"] = _text(data.get("brand"))
    out["Issuing bank"] = _text(data.get("bank"))
    out["Expires (MM/YYYY)"] = _text(data.get("expiration"))
    out["Issuing country"] = _text(data.get("country"))
    out["State code"] = _text(data.get("state_code"))
    out["Postal code"] = _text(data.get("zip"))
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
    out["Post content"] = _data_text(event, "content") or _highlight_text(
        event, "content", "description"
    )
    out["Author"] = _text(actor.get("name"))
    out["Topic"] = _text(context.get("topic_title"))
    out["Forum section"] = _text(context.get("category_path_name"))
    out["Posted at"] = _data_text(event, "posted_at")
    out["Post URL (text)"] = _data_text(event, "url")
    out["Category"] = _text(context.get("category_name"))
    out["Author ID"] = _text(actor.get("id"))
    out["Topic ID"] = _text(context.get("topic_id"))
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
    out["First post"] = _text(data.get("first_post_preview"))
    out["Author"] = _text(actor.get("name"))
    out["Category"] = _text(data.get("category_name"))
    out["Tags"] = _join(_as_list(data.get("tags")))
    out["Created at"] = _text(data.get("posted_at"))
    out["Last reply at"] = _text(data.get("last_reply_at"))
    out["Topic URL (text)"] = _text(data.get("url"))
    out["Author ID"] = _text(actor.get("id"))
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
    out["Username"] = _text(data.get("username"))
    out["Rank"] = _text(data.get("title"))
    out["Posts"] = _text(data.get("posts_count"))
    out["Registered at"] = _text(data.get("registered_at"))
    out["Last active at"] = _text(data.get("last_active_at"))
    out["Profile URL (text)"] = _text(data.get("url"))
    out["Actor name"] = _text(actor.get("name"))
    out["Actor ID"] = _text(actor.get("id"))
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
    out["Seller description"] = _text(data.get("about"))
    out["Seller"] = _text(data.get("username"))
    rating = _text(data.get("rating"))
    ratings_count = _text(data.get("ratings_count"))
    if rating and ratings_count:
        out["Rating"] = f"{rating} ({ratings_count} ratings)"
    elif rating:
        out["Rating"] = rating
    elif ratings_count:
        out["Rating"] = f"({ratings_count} ratings)"
    out["Transactions"] = _text(data.get("transactions_count"))
    out["Seller since"] = _text(data.get("created_at"))
    out["Last active at"] = _text(data.get("last_active_at"))
    out["Seller URL (text)"] = _text(data.get("url"))
    out["Actor name"] = _text(actor.get("name"))
    out["Actor ID"] = _text(actor.get("id"))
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
    out["Description"] = _data_text(event, "content") or _highlight_text(
        event, "description", "content"
    )
    out["Classified as"] = _true_flag_labels(
        _as_dict(classification.get("classes")), _LISTING_CLASS_LABELS
    )
    out["Listing type"] = _true_flag_labels(
        _as_dict(classification.get("types")), _LISTING_TYPE_LABELS
    )
    out["Price"] = _combine(data.get("price"), data.get("currency"))
    out["Seller"] = _text(actor.get("name"))
    out["Market category"] = _text(context.get("category_name"))
    out["In stock"] = _data_text(event, "stock_count")
    out["Escrow required"] = _text(_dig(event, "escrow"))
    out["Listing URL (text)"] = _data_text(event, "url")
    out["Ships from"] = _join(_as_list(data.get("ship_from")))
    out["Ships to"] = _join(_as_list(data.get("ship_to")))
    out["Seller ID"] = _text(actor.get("id"))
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
    out["Message"] = _data_text(event, "content") or _highlight_text(
        event, "message", "content"
    )
    out["Author"] = _text(actor.get("name")) or _data_text(event, "actor", "name")
    out["Channel or group"] = _text(context.get("conversation_name")) or _data_text(
        event, "context", "conversation_name"
    )
    out["Posted at"] = _data_text(event, "posted_at")
    was_forwarded_raw = _dig(event, "was_forwarded")
    out["Forwarded"] = _text(was_forwarded_raw)
    was_forwarded = was_forwarded_raw is True or _text(was_forwarded_raw).lower() in {
        "yes",
        "true",
        "1",
    }
    if was_forwarded:
        out["Forwarded from"] = _text(
            forward_info.get("forwarded_from_username")
        ) or _data_text(event, "forward_info", "forwarded_from_username")
    else:
        out["Forwarded from"] = ""
    out["Forwarded message time"] = _text(
        forward_info.get("forwarded_message_time")
    ) or _data_text(event, "forward_info", "forwarded_message_time")
    out["Parent UID"] = _text(parent_context.get("parent_uid")) or _data_text(
        event, "parent_context", "parent_uid"
    )
    out["Author ID"] = _text(actor.get("id")) or _data_text(event, "actor", "id")
    out["Conversation ID"] = _text(context.get("conversation_id")) or _data_text(
        event, "context", "conversation_id"
    )
    return out

def _blog_post(event: dict) -> dict[str, str]:
    out = _empty(("Posted at", "Post URL (text)", "Post content"))
    data = _data(event)
    out["Posted at"] = _text(data.get("posted_at"))
    out["Post URL (text)"] = _text(data.get("url"))
    out["Post content"] = _text(data.get("content"))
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
    out["Paste content (in full)"] = _text(data.get("content"))
    out["Author"] = _text(actor.get("name"))
    out["Expires at"] = _text(data.get("expires_at"))
    out["Paste URL (text, not a link)"] = _text(data.get("url"))
    out["Syntax"] = _text(data.get("syntax"))
    out["Author ID"] = _text(actor.get("id"))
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
    out["Repository"] = _text(data.get("repository"))
    out["File or resource"] = _text(data.get("title"))
    out["Source URL"] = _text(data.get("url"))
    out["Secrets detected"] = _text(data.get("contains_secrets"))

    secrets = _expand_items(event, "secrets")
    out["Secret type"] = _items_field(secrets, "secret_type")
    out["Severity (1 to 5)"] = _items_field(secrets, "secret_severity")
    out["Secret (as shown in Flare)"] = _items_field(secrets, "obfuscated_content")
    out["Secret hash"] = _items_field(secrets, "secret_hash")

    out["Author"] = _text(actor.get("name"))
    out["Commit, kind"] = _combine(data.get("sha"), data.get("type"), sep=", ")
    out["Created at"] = _text(data.get("created_at"))
    out["Code (monospace)"] = _text(data.get("content"))
    out["Author ID"] = _text(actor.get("id"))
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
    out["Secret type"] = _text(data.get("type"))
    out["Repository"] = _text(parent.get("repository"))
    out["File or resource"] = _text(parent.get("title"))
    start_line = _text(position.get("start_line"))
    end_line = _text(position.get("end_line"))
    if start_line and end_line:
        out["Lines"] = f"{start_line} to {end_line}"
    elif start_line or end_line:
        out["Lines"] = start_line or end_line
    out["Source URL"] = _text(parent.get("url"))
    out["Code (monospace)"] = _text(parent.get("content"))
    out["Author"] = _text(parent_actor.get("name"))
    out["Commit"] = _text(parent.get("sha"))
    out["Created at"] = _text(parent.get("created_at"))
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
    out["Post content"] = _text(data.get("content"))
    out["Site"] = _text(data.get("site"))
    out["Question"] = _text(data.get("topic_title"))
    out["Author"] = _text(actor.get("name"))
    out["Posted at"] = _text(data.get("created_at"))
    out["Post URL"] = _text(data.get("url"))
    out["Topic ID"] = _text(data.get("topic_id"))
    out["Author ID"] = _text(actor.get("id"))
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
    out["Site"] = _text(data.get("site"))
    out["Tags"] = _join(_as_list(data.get("tags")))
    out["Author"] = _text(actor.get("name"))
    out["Posted at"] = _text(data.get("created_at"))
    out["Question URL"] = _text(data.get("url"))
    out["Author ID"] = _text(actor.get("id"))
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
    out["Resource URL"] = _text(data.get("url"))
    out["Host"] = _text(data.get("host"))
    out["File name, type"] = _combine(
        data.get("filename"),
        _join(_as_list(data.get("filetypes"))),
        sep=", ",
    )
    out["Search query"] = _text(data.get("search_query"))
    out["Extracted content"] = _text(data.get("content"))
    out["Browser URL"] = _text(data.get("browser_url"))
    out["Search URL"] = _text(data.get("search_url"))
    return out


def _social_media_account(event: dict) -> dict[str, str]:
    out = _empty(("Username", "Platform", "Profile URL"))
    data = _data(event)
    out["Username"] = _text(data.get("username"))
    out["Platform"] = _text(data.get("site"))
    out["Profile URL"] = _text(data.get("url"))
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
    out["Lookalike domain (text, not a link)"] = _data_text(event, "domain")
    out["Imitates"] = _join(_as_list(data.get("identifier_domains")))
    out["Registered at"] = _data_text(event, "registered_at")
    out["Certificate issuer"] = _data_text(event, "issuer")
    out["Certificate subject"] = _data_text(event, "subject")
    out["Feed"] = _data_text(event, "feed")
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
    out["IP address, port"] = _combine(
        _dig(event, "ip_address"), _dig(event, "port"), sep=", "
    )
    out["Protocol"] = _data_text(event, "service")
    out["Product"] = _data_text(event, "product")
    out["Hostname"] = _data_text(event, "hostname")
    out["Network owner, ASN"] = _combine(
        _dig(event, "organization"), _dig(event, "asn"), sep=", "
    )
    out["Country"] = _data_text(event, "country_code")
    out["Service URL (text)"] = _data_text(event, "url")
    out["Service response (monospace)"] = _data_text(event, "content")
    out["Possible vulnerabilities (CVE, plain text)"] = _join(
        _as_list(data.get("vulnerabilities"))
    )
    return out


def _bucket(event: dict) -> dict[str, str]:
    out = _empty(("Bucket host", "Provider", "Bucket URL (text)"))
    data = _data(event)
    bucket = _as_dict(data.get("bucket"))
    out["Bucket host"] = _text(bucket.get("host"))
    out["Provider"] = _text(bucket.get("provider"))
    out["Bucket URL (text)"] = _text(data.get("url"))
    return out


def _bucket_object(event: dict) -> dict[str, str]:
    out = _empty(("File URL (text)", "Bucket host", "Provider"))
    data = _data(event)
    bucket = _as_dict(data.get("bucket"))
    out["File URL (text)"] = _text(data.get("url"))
    out["Bucket host"] = _text(bucket.get("host"))
    out["Provider"] = _text(bucket.get("provider"))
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
    out["Repository URL"] = _text(data.get("url"))
    out["Pulls"] = _text(data.get("pull_count"))
    out["Stars"] = _text(data.get("star_count"))
    out["Last updated at"] = _text(data.get("last_updated_at"))
    out["Created at"] = _text(data.get("registered_at"))
    out["Collaborators"] = _text(data.get("collaborator_count"))
    out["Last modified at"] = _text(data.get("last_modified_at"))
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
    out["Digest"] = _text(data.get("digest"))
    out["Platform"] = _combine(data.get("os"), data.get("architecture"), sep="/")
    out["Last pushed at"] = _text(data.get("last_pushed_at"))
    out["Image content: manifest or description"] = _text(data.get("content"))
    out["Last pulled at"] = _text(data.get("last_pulled_at"))
    return out


def _experimental(event: dict) -> dict[str, str]:
    out = _empty(("Content (plain text)", "Source", "URL (text)", "Attributes"))
    data = _data(event)
    out["Content (plain text)"] = _text(data.get("content"))
    out["Source"] = _text(data.get("source"))
    out["URL (text)"] = _text(data.get("url"))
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
    """Return Label -> value for the event's type. Missing paths are ``""``."""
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