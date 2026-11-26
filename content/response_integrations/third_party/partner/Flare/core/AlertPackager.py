"""Build SOAR AlertInfo packages from Flare findings."""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import uuid
from typing import Any
from urllib.parse import urlparse

from soar_sdk.SiemplifyUtils import unix_now

from .constants import (
    DEVICE_PRODUCT,
    PRODUCT_NAME,
    SEVERITY_TO_ALERT_PRIORITY,
    TYPE_DISPLAY_NAME,
    VENDOR_NAME,
)
from .utils import flare_url_for_uid, safe_log

_MARK_RE = re.compile(r"</?mark>", re.IGNORECASE)


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _nonempty_str(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return text


def _metadata(event: dict) -> dict:
    return _as_dict(event.get("metadata"))


def _data(event: dict) -> dict:
    return _as_dict(event.get("data"))


def _tenant_meta(event: dict) -> dict:
    """Tenant-scoped metadata from the Flare finding (top-level or nested)."""
    top = _as_dict(event.get("tenant_metadata"))
    if top:
        return top
    return _as_dict(_metadata(event).get("tenant"))


def _severity(event: dict) -> str:
    """Flare event severity from metadata.severity, not tenant_metadata.severity.

    tenant_metadata.severity is an object ({original, override}) and must not
    be stringified into the SecOps Severity field.
    """
    meta = _metadata(event)
    data = _data(event)
    for raw in (meta.get("severity"), data.get("severity")):
        if isinstance(raw, str) and raw.strip():
            return raw.strip().lower()
    return "info"


def _source_type(event: dict) -> str:
    meta = _metadata(event)
    data = _data(event)
    return str(
        meta.get("type")
        or data.get("type")
        or event.get("event_type")
        or "unknown"
    ).strip() or "unknown"


def _uid(event: dict) -> str:
    return str(_metadata(event).get("uid") or event.get("uid") or "").strip()


def _finding_title(event: dict) -> str:
    """Top-level title, then data.title. Empty when neither is set."""
    for candidate in (event.get("title"), _data(event).get("title")):
        text = _nonempty_str(candidate)
        if text:
            return text
    return ""


def _title(event: dict) -> str:
    """Alert/event display name: prefer top-level title, then nested fallbacks."""
    finding_title = _finding_title(event)
    if finding_title:
        return finding_title
    meta = _metadata(event)
    data = _data(event)
    for candidate in (
        data.get("name"),
        meta.get("title"),
        meta.get("name"),
    ):
        text = _nonempty_str(candidate)
        if text:
            return text
    source_type = _source_type(event)
    return TYPE_DISPLAY_NAME.get(source_type, "Flare Threat Exposure Finding")


def _case_rule_generator(event: dict) -> str:
    """Case name shown as rule_generator: Flare-{title}, or Flare - No Title."""
    finding_title = _finding_title(event)
    if finding_title:
        return f"{VENDOR_NAME}-{finding_title}"
    return f"{VENDOR_NAME} - No Title"


def _alert_rule_metadata(event: dict) -> dict:
    """Alert-rule fields stamped onto the finding when Fetch Via Alerts is on."""
    alert_rule = event.get("_flare_alert_rule")
    if not isinstance(alert_rule, dict):
        return {}
    metadata: dict = {}
    _set_if(metadata, "alert_id", alert_rule.get("alert_id"))
    _set_if(metadata, "alert_name", alert_rule.get("alert_name"))
    _set_if(metadata, "alert_channel_id", alert_rule.get("alert_channel_id"))
    _set_if(metadata, "alert_channel_name", alert_rule.get("alert_channel_name"))
    _set_if(metadata, "alert_channel_type", alert_rule.get("alert_channel_type"))
    _set_if(metadata, "search_types", _csv_field(alert_rule.get("search_types")))
    _set_if(metadata, "risks", _csv_field(alert_rule.get("risks")))
    return metadata


def _flare_url(event: dict) -> str:
    meta = _metadata(event)
    url = meta.get("flare_url")
    if url:
        return str(url)
    return flare_url_for_uid(_uid(event))


def _http_url(value: Any) -> str:
    text = _nonempty_str(value)
    if text.startswith(("http://", "https://")):
        return text
    return ""


def _source_system_url(event: dict) -> str:
    """Link back to Flare, or the finding page URL. Empty when neither is a URL."""
    return _http_url(_metadata(event).get("flare_url")) or _http_url(
        _data(event).get("url")
    )


def _source_rule_identifier(event: dict, finding_key: str) -> str:
    """Finding source id (data.source.id). Falls back to the Flare uid."""
    source = _as_dict(_data(event).get("source"))
    return _nonempty_str(source.get("id")) or finding_key


def _timestamp(event: dict) -> str:
    meta = _metadata(event)
    return str(
        meta.get("matched_at")
        or meta.get("estimated_created_at")
        or meta.get("created_at")
        or ""
    )


def _unix_timestamp(event: dict, fallback_time: int) -> int:
    """Parse the event timestamp into a UNIX timestamp in milliseconds."""
    ts_str = _timestamp(event)
    if not ts_str:
        return fallback_time
    try:
        ts_str = ts_str.replace("Z", "+00:00")
        dt = datetime.datetime.fromisoformat(ts_str)
        return int(dt.timestamp() * 1000)
    except Exception:
        try:
            clean_str = ts_str.split("+")[0].replace("Z", "")
            if "." in clean_str:
                dt = datetime.datetime.strptime(clean_str, "%Y-%m-%dT%H:%M:%S.%f")
            else:
                dt = datetime.datetime.strptime(clean_str, "%Y-%m-%dT%H:%M:%S")
            return int(dt.replace(tzinfo=datetime.timezone.utc).timestamp() * 1000)
        except Exception:
            return fallback_time


_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _identifiers(event: dict) -> list:
    """Flare puts identifiers on the event, or under data after enrichment."""
    for container in (event, _data(event), _metadata(event)):
        raw = container.get("identifiers")
        if isinstance(raw, list) and raw:
            return raw
    return []


def _looks_like_host(value: str) -> bool:
    text = value.strip()
    if not text or " " in text or "@" in text:
        return False
    if _IPV4_RE.match(text):
        return False
    if text.startswith(("http://", "https://")):
        return True
    return "." in text


def _host_from_value(value: str) -> str:
    text = str(value).strip()
    if text.startswith(("http://", "https://")):
        return (urlparse(text).hostname or "").strip()[:255]
    return text[:255]


def _destination_host(event: dict) -> str:
    """Monitored identifier name, used as DestinationHostName and the grouping key.

    Victim domain and other event fields are not used. An event with no
    identifier name has no grouping key.
    """
    for ident in _identifiers(event):
        if not isinstance(ident, dict) or not ident.get("name"):
            continue
        host = _host_from_value(str(ident["name"]))
        if host and _looks_like_host(host):
            return host
    return ""


_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_HASH_LENGTHS = (32, 40, 64)
# Real file-hash fields only. data.sha (Git commit SHA) and credential_hash are
# not file hashes and are left as plain event fields.
_FILE_HASH_KEYS = (
    "sha256",
    "sha1",
    "md5",
    "file_hash",
    "file_sha256",
    "file_sha1",
    "file_md5",
)


def _join_unique(values: Any) -> str:
    """Comma-join non-empty values once each, for delimiter-based entity mapping."""
    seen: list[str] = []
    for value in values:
        text = _nonempty_str(value)
        if text and text not in seen:
            seen.append(text)
    return ",".join(seen)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def _identifier_domains_and_ips(event: dict) -> tuple[list[str], list[str]]:
    """Split identifier names into domains/hosts and IP addresses."""
    domains: list[str] = []
    ips: list[str] = []
    for ident in _identifiers(event):
        if not isinstance(ident, dict) or not ident.get("name"):
            continue
        value = _host_from_value(str(ident["name"]))
        if not value:
            continue
        if _is_ip(value):
            ips.append(value)
        elif _looks_like_host(value):
            domains.append(value)
    return domains, ips


def _event_ips(event: dict) -> str:
    data = _data(event)
    victim = _as_dict(data.get("victim_information"))
    _domains, identifier_ips = _identifier_domains_and_ips(event)
    candidates = [data.get("ip_address"), victim.get("ip_address"), *identifier_ips]
    return _join_unique(
        _nonempty_str(item) for item in candidates if _is_ip(_nonempty_str(item))
    )


def _event_domains(event: dict) -> str:
    domains, _ips = _identifier_domains_and_ips(event)
    return _join_unique(domains)


def _event_hostnames(event: dict) -> str:
    hostname = _nonempty_str(_data(event).get("hostname"))
    if hostname and " " not in hostname and not _is_ip(hostname):
        return hostname
    return ""


def _event_users(event: dict) -> str:
    data = _data(event)
    victim = _as_dict(data.get("victim_information"))
    return _join_unique(
        (
            data.get("identity_name"),
            victim.get("username"),
            _actor_name(event),
        )
    )


def _event_urls(event: dict) -> str:
    data = _data(event)
    urls = _join_unique(
        _http_url(data.get(key)) for key in ("url", "site_url")
    )
    return urls or _nonempty_str(data.get("url"))


def _event_file_hashes(event: dict) -> str:
    data = _data(event)
    hashes = []
    for key in _FILE_HASH_KEYS:
        text = _nonempty_str(data.get(key))
        if len(text) in _HASH_LENGTHS and _HEX_RE.match(text):
            hashes.append(text.lower())
    return _join_unique(hashes)


def _safe_json(value: Any) -> str:
    try:
        return json.dumps(value, default=str)
    except Exception:
        return str(value)


def _status(event: dict) -> str:
    tenant = _tenant_meta(event)
    if tenant.get("remediated_at"):
        return "remediated"
    if tenant.get("ignored_at"):
        return "ignored"
    return "open"


def _strip_marks(text: str) -> str:
    return _MARK_RE.sub("", text).strip()


def _first_highlight_text(event: dict) -> str:
    highlights = _as_dict(event.get("highlights"))
    for key, value in highlights.items():
        if str(key).endswith(".specchar"):
            continue
        if isinstance(value, list):
            for item in value:
                text = _strip_marks(_nonempty_str(item))
                if text:
                    return text
        else:
            text = _strip_marks(_nonempty_str(value))
            if text:
                return text
    return ""


def _description(event: dict) -> str:
    data = _data(event)
    for candidate in (
        data.get("content"),
        data.get("description"),
        data.get("body"),
        _first_highlight_text(event),
    ):
        text = _strip_marks(_nonempty_str(candidate))
        if text:
            return text
    return ""


def _actor_name(event: dict) -> str:
    actor = _as_dict(_data(event).get("actor"))
    return _nonempty_str(actor.get("name") or actor.get("id"))


def _first_identifier(event: dict) -> tuple[str, str]:
    for ident in _identifiers(event):
        if not isinstance(ident, dict):
            continue
        ident_id = _nonempty_str(ident.get("id"))
        ident_name = _nonempty_str(ident.get("name"))
        if ident_id or ident_name:
            return ident_id, ident_name
    return "", ""


def _classification_summary(event: dict) -> str:
    classification = _as_dict(_data(event).get("classification"))
    flags: list[str] = []
    for group_name in ("classes", "types"):
        group = _as_dict(classification.get(group_name))
        for key, value in group.items():
            if value is True:
                flags.append(str(key))
    return ", ".join(flags)


def _csv_field(values: Any) -> str:
    """Join an alert-rule list into one SOAR event field."""
    if not isinstance(values, (list, tuple)):
        return ""
    parts = []
    for value in values:
        text = _nonempty_str(value)
        if text and text not in parts:
            parts.append(text)
    return ", ".join(parts)


def _set_if(payload: dict, key: str, value: Any) -> None:
    text = _nonempty_str(value) if not isinstance(value, (int, float, bool)) else value
    if isinstance(text, str):
        if text:
            payload[key] = text
        return
    if text is not None and text != "":
        payload[key] = text


def build_event_dict(
    event: dict,
    start_time: int,
    end_time: int,
    tenant_id: Any = None,
) -> dict:
    """Flat SOAR event payload for AlertInfo.events.

    ``tenant_id`` is the tenant the connector fetched this event for. Flare
    event metadata does not carry it, so the packaged event uses this value.
    """
    uid = _uid(event)
    event_type = _source_type(event)
    severity = _severity(event)
    meta = _metadata(event)
    data = _data(event)
    tenant = _tenant_meta(event)
    victim = _as_dict(data.get("victim_information"))
    source = _as_dict(data.get("source"))
    context = _as_dict(data.get("context"))
    ident_id, ident_name = _first_identifier(event)
    actor = _actor_name(event)
    description = _description(event)
    tags = tenant.get("tags") if isinstance(tenant.get("tags"), list) else []
    alert_rule = event.get("_flare_alert_rule")
    if not isinstance(alert_rule, dict):
        alert_rule = {}
    event_for_details = {
        key: value for key, value in event.items() if key != "_flare_alert_rule"
    }

    payload = {
        "StartTime": start_time,
        "EndTime": end_time,
        "name": _title(event),
        "device_vendor": VENDOR_NAME,
        "device_product": DEVICE_PRODUCT,
        # product_log_id / event_class_id / flare_uid stay the Flare UID so
        # closed-case remediation can still find the event. The connector
        # EventClassId setting points at event_type, which is the category.
        "product_log_id": uid,
        "flare_uid": uid,
        "event_class_id": uid,
        "DeviceEventClassID": event_type,
        "Severity": severity,
        # SecOps case severity reads these names. Without them the column is [unknown].
        "severity": severity,
        "sa_rule_severity": severity,
        "event_type": event_type,
        "exposure_type": event_type,
        "status": _status(event),
        "flare_url": _flare_url(event),
        "tenant_id": str(tenant_id if tenant_id not in (None, "") else ""),
        "details": _safe_json(event_for_details),
    }

    # Present only when the connector fetched this event from an alert rule.
    _set_if(payload, "alert_id", alert_rule.get("alert_id"))
    _set_if(payload, "alert_name", alert_rule.get("alert_name"))
    _set_if(payload, "alert_channel_id", alert_rule.get("alert_channel_id"))
    _set_if(payload, "alert_channel_name", alert_rule.get("alert_channel_name"))
    _set_if(payload, "alert_channel_type", alert_rule.get("alert_channel_type"))
    _set_if(payload, "search_types", _csv_field(alert_rule.get("search_types")))
    _set_if(payload, "risks", _csv_field(alert_rule.get("risks")))

    _set_if(payload, "estimated_created_at", meta.get("estimated_created_at"))
    _set_if(payload, "matched_at", meta.get("matched_at"))
    # Prefer matched_at for the generic creation stamp used elsewhere.
    if not payload.get("estimated_created_at") and not payload.get("matched_at"):
        _set_if(payload, "estimated_created_at", _timestamp(event))

    _set_if(payload, "description", description)
    _set_if(payload, "source_name", source.get("name"))
    _set_if(payload, "source_id", source.get("id"))
    _set_if(payload, "category", context.get("category_name"))
    if tags:
        payload["tags"] = ", ".join(str(tag) for tag in tags if tag is not None)
    _set_if(payload, "notes", tenant.get("notes"))

    host = _destination_host(event)
    if host:
        # Alert Grouping (Product Flare, Group By Entities) matches this field.
        payload["DestinationHostName"] = host
    _set_if(payload, "identifier_id", ident_id)
    _set_if(payload, "identifier_name", ident_name)
    identity_name = _nonempty_str(data.get("identity_name"))
    _set_if(payload, "DestinationUserName", identity_name)
    if actor:
        payload["SourceUserName"] = actor
        payload["ThreatActor"] = actor
    elif identity_name:
        payload["SourceUserName"] = identity_name

    _set_if(payload, "victim_name", victim.get("display_name") or victim.get("name"))
    _set_if(payload, "victim_domain", victim.get("domain"))
    _set_if(payload, "victim_os", victim.get("os"))
    _set_if(payload, "victim_isp", victim.get("isp"))
    _set_if(payload, "victim_location", victim.get("location"))
    _set_if(payload, "victim_industry", victim.get("industry"))
    _set_if(payload, "victim_country", victim.get("country"))

    # Flat entity keys. Multiple values are comma-joined; the ontology splits
    # them with the delimiter extract function (same pattern as the Vega ontology).
    _set_if(payload, "domain", _event_domains(event))
    _set_if(payload, "ip", _event_ips(event))
    _set_if(payload, "hostname", _event_hostnames(event))
    _set_if(payload, "user", _event_users(event))
    _set_if(payload, "url", _event_urls(event))
    _set_if(payload, "hash", _event_file_hashes(event))
    _set_if(payload, "repository", data.get("repository"))
    _set_if(payload, "sha", data.get("sha"))
    if event_type in ("driller", "driller_source_code") or data.get("repository"):
        _set_if(payload, "code_type", data.get("type"))
    _set_if(payload, "price", data.get("price"))
    _set_if(payload, "currency", data.get("currency"))
    classification = _classification_summary(event)
    if classification:
        payload["classification"] = classification

    return payload


def create_alerts(
    events: list,
    siemplify,
    tenant_id: int,
    logger_instance=None,
) -> list:
    """Build one AlertInfo per Flare finding, with exactly one event.

    Case grouping is left to the connector's Alert Grouping rule in Google
    SecOps, which runs after return_package(). rule_generator is Flare-{title}.
    """
    # Import here so managers stay importable outside the SecOps runtime.
    from soar_sdk.SiemplifyConnectorsDataModel import AlertInfo

    if not events:
        return []

    alerts = []
    current_time = unix_now()
    tenant_key = str(tenant_id or "flare")
    safe_log(
        logger_instance,
        "info",
        "Packaging %d Flare finding(s) for tenant_id=%s into individual alerts.",
        len(events),
        tenant_key,
    )

    for index, event in enumerate(events, start=1):
        source_type = _source_type(event)
        display_type = TYPE_DISPLAY_NAME.get(
            source_type, source_type.replace("_", " ").title()
        )
        finding_key = _uid(event) or str(uuid.uuid4())
        # TEMP: suffix ticket/display ids so already-ingested Flare UIDs are
        # treated as new alerts during re-test. Remove before shipping.
        ingest_test_suffix = ":test-91"
        alert_id = f"{tenant_key}:{finding_key}{ingest_test_suffix}"
        severity = _severity(event)
        event_time = _unix_timestamp(event, current_time)
        description = _description(event)
        alert_metadata = _alert_rule_metadata(event)
        source_url = _source_system_url(event)

        alert = AlertInfo()
        alert.display_id = f"{VENDOR_NAME}:{finding_key}{ingest_test_suffix}-{index}"
        alert.ticket_id = alert_id
        alert.rule_generator = f"{_case_rule_generator(event)}-{index}"
        alert.device_event_class_id = alert_id
        alert.name = _title(event)
        # Identifier name only. No identifier name leaves the grouping key empty.
        grouping_key = _destination_host(event)
        alert.source_grouping_identifier = grouping_key
        alert.sourceGroupIdentifier = grouping_key
        alert.start_time = event_time
        alert.end_time = event_time
        alert.priority = SEVERITY_TO_ALERT_PRIORITY.get(severity, 40)
        alert.severity = severity
        alert.sa_rule_severity = severity
        alert.device_vendor = VENDOR_NAME
        alert.device_product = PRODUCT_NAME
        alert.environment = siemplify.context.connector_info.environment
        if source_url:
            alert.source_system_url = source_url
        alert.source_rule_identifier = _source_rule_identifier(event, finding_key)
        alert.alert_metadata = alert_metadata
        alert.description = (
            description
            or f"1 Flare threat exposure finding of type {source_type}."
        )
        alert.case_tags = [VENDOR_NAME, source_type, display_type]
        event_payload = build_event_dict(event, event_time, event_time, tenant_id)
        # TEMP: suffix the event type (for example ":test-89-service") so the
        # tenant registers a fresh ontology event row during re-test. The
        # connector EventClassId setting reads event_type. Remove before shipping.
        test_event_type = f"{ingest_test_suffix}-{source_type}"
        event_payload["event_type"] = ":test-90"
        event_payload["DeviceEventClassID"] = test_event_type
        alert.events = [event_payload]
        alert.extensions = {
            "SourceType": source_type,
            "SourceTypeDisplay": display_type,
            "FindingCount": 1,
            "TenantId": tenant_key,
            "FlareUid": finding_key,
            "CaseId": alert_id,
            "IngestIndex": index,
        }
        alerts.append(alert)

    return alerts
