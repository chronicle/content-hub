"""Build SecOps case insight payloads from Vega incident records."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

from .constants import DEVICE_PRODUCT, VENDOR_NAME
from .mapping import incident_alert_stubs, rank_signals, record_name

_NA = "NA"


def _insight_value(value: Any) -> str:
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, default=str)
    else:
        text = str(value)
    return html.escape(text)


def _is_empty(value: Any) -> bool:
    return value in (None, "", [], {})


def _display_or_na(value: Any) -> str:
    if _is_empty(value):
        return _NA
    return _insight_value(value)


def _verdict_text(record: SingleJson) -> str:
    verdict = str(record.get("verdict") or "").strip()
    reasoning = str(record.get("verdictReasoning") or "").strip()
    if verdict and reasoning:
        return f"{verdict} — {reasoning}"
    return verdict or reasoning


def build_case_description(incident: SingleJson) -> str:
    """Case Description: Vega incidentSummary only."""
    record = incident if isinstance(incident, dict) else {}
    return str(record.get("incidentSummary") or "").strip()


def _as_string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if not isinstance(value, list):
        return []
    rows: list[str] = []
    for item in value:
        text = str(item or "").strip()
        if text:
            rows.append(text)
    return rows


def _ordered_list_html(items: list[str]) -> str:
    if not items:
        return _NA
    parts = ["<ol>"]
    for item in items:
        parts.append(f"<li>{html.escape(item)}</li>")
    parts.append("</ol>")
    return "".join(parts)


def _findings_html(value: Any) -> str:
    return _ordered_list_html(_as_string_list(value))


def _recommended_actions_html(value: Any) -> str:
    if _is_empty(value):
        return _NA
    if not isinstance(value, list):
        return _NA
    items: list[str] = []
    for raw in value:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip()
        description = str(raw.get("description") or "").strip()
        if name and description:
            text = f"{name} — {description}"
        else:
            text = name or description
        if text:
            items.append(text)
    if not items:
        return _NA
    parts = ["<ul>"]
    for item in items:
        parts.append(f"<li>{html.escape(item)}</li>")
    parts.append("</ul>")
    return "".join(parts)


def _type_value_table_html(value: Any) -> str:
    if _is_empty(value) or not isinstance(value, list):
        return _NA
    rows: list[tuple[str, str]] = []
    for raw in value:
        if not isinstance(raw, dict):
            continue
        type_ = str(raw.get("type") or "").strip()
        val = str(raw.get("value") or "").strip()
        if not type_ and not val:
            continue
        rows.append((type_ or _NA, val or _NA))
    if not rows:
        return _NA
    parts = [
        "<table border='1' cellpadding='4' cellspacing='0'>",
        "<thead><tr><th>Type</th><th>Value</th></tr></thead>",
        "<tbody>",
    ]
    for type_, val in rows:
        parts.append(
            f"<tr><td>{html.escape(type_)}</td><td>{html.escape(val)}</td></tr>"
        )
    parts.append("</tbody></table>")
    return "".join(parts)


def _alert_href_by_id(alert_records: list[SingleJson] | None) -> dict[str, str]:
    """Map getAlerts ids → href (nested getIncidents stubs have no href)."""
    out: dict[str, str] = {}
    for row in alert_records or []:
        if not isinstance(row, dict):
            continue
        href = str(row.get("href") or row.get("link") or "").strip()
        if not href:
            continue
        for key in (row.get("id"), row.get("alertId"), row.get("vegaAlertId")):
            text = str(key or "").strip()
            if text and text not in out:
                out[text] = href
    return out


def _top_signals_html(
    record: SingleJson,
    *,
    alert_records: list[SingleJson] | None = None,
    limit: int = 10,
) -> str:
    stubs = [dict(item) for item in incident_alert_stubs(record) if isinstance(item, dict)]
    ranked = rank_signals(stubs, limit) if stubs else []
    if not ranked:
        return _NA
    href_by_id = _alert_href_by_id(alert_records)
    parts = ["<ul>"]
    for item in ranked:
        alert_id = str(item.get("alertId") or item.get("id") or "").strip()
        name = record_name(item)
        label = f"{alert_id} — {name}" if alert_id else name
        href = href_by_id.get(alert_id, "")
        li = html.escape(label)
        if href:
            safe_href = html.escape(href, quote=True)
            li = f"{li}<br/><a href='{safe_href}' target='_blank'>{html.escape(href)}</a>"
        parts.append(f"<li>{li}</li>")
    parts.append("</ul>")
    return "".join(parts)


def should_write_incident_insight(incident_ms: int, last_insight_ms: int) -> bool:
    """True when we should create a new case insight from the Vega incident.

    Compares Vega ``lastUpdated``/``updatedAt`` (UTC epoch ms) to the case
    watermark. Writes when there is no watermark, the Vega stamp moved, or the
    watermark is ahead of Vega (stale pin from an old wall-clock fallback).
    """
    if last_insight_ms <= 0:
        return True
    if incident_ms <= 0:
        return False
    return incident_ms != last_insight_ms


def build_incident_insight(
    incident: SingleJson,
    *,
    signals_in_case: int,
    total_signals: int | None = None,
    alert_records: list[SingleJson] | None = None,
) -> str:
    """HTML key/value insight for a Vega incident case (rendered on case wall)."""
    record = incident if isinstance(incident, dict) else {}
    total = total_signals
    if total is None:
        try:
            total = int(record.get("alertsCount") or 0)
        except (TypeError, ValueError):
            total = 0
    total = max(int(total or 0), int(signals_in_case or 0))
    in_case = max(0, int(signals_in_case or 0))

    incident_id = str(record.get("vegaUniqueIncidentId") or record.get("id") or record.get("incidentId") or "").strip()
    link = str(record.get("link") or record.get("href") or "").strip()
    # shortcut: Vega API exposes one verdict field; no separate analyst verdict yet
    verdict = _verdict_text(record)

    created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    body_parts: list[str] = [
        f"<strong>Insight Created: </strong>{created}<br/>",
        f"<strong>Vega Incident ID: </strong>{_display_or_na(incident_id)}<br/>",
        f"<strong>Vega Verdict: </strong>{_display_or_na(verdict)}<br/>",
        f"<strong>Vega Investigation Status: </strong>{_display_or_na(record.get('investigationStatus'))}<br/>",
        f"<strong>Vega User Status: </strong>{_display_or_na(record.get('userStatus'))}<br/>",
        f"<strong>Vega Signals: </strong>{html.escape(f'{total} total, {in_case} in case')}<br/>",
        f"<strong>Incident Findings: </strong>{_findings_html(record.get('incidentFindings'))}<br/>",
        f"<strong>Recommended Actions: </strong>{_recommended_actions_html(record.get('recommendedActions'))}<br/>",
        f"<strong>Top Signals: </strong>{_top_signals_html(record, alert_records=alert_records)}<br/>",
        f"<strong>Typed Assets: </strong>{_type_value_table_html(record.get('typedAssets'))}<br/>",
        f"<strong>Typed Observables: </strong>{_type_value_table_html(record.get('typedObservables'))}<br/>",
    ]
    if link:
        safe_link = html.escape(link, quote=True)
        body_parts.append(f"<p>Open in Vega: <a href='{safe_link}' target='_blank'>{html.escape(link)}</a></p>")
    return f"<div>{''.join(body_parts)}</div>"


def extract_incident_id_from_ticket(ticket_id: str) -> str:
    """Parse ``Vega:incident:<incident_id>:signal:<alert_id>`` → incident id."""
    text = str(ticket_id or "").strip()
    prefix = "Vega:incident:"
    if not text.lower().startswith(prefix.lower()):
        return ""
    rest = text[len(prefix) :]
    if ":signal:" in rest:
        return rest.split(":signal:", 1)[0].strip()
    # Grouping id form without signal suffix.
    return rest.split(":", 1)[0].strip() if rest else ""


def extract_signal_id_from_ticket(ticket_id: str) -> str:
    """Parse ``Vega:incident:<incident_id>:signal:<alert_id>`` → alert/signal id."""
    text = str(ticket_id or "").strip()
    marker = ":signal:"
    lower = text.lower()
    idx = lower.find(marker)
    if idx < 0:
        return ""
    rest = text[idx + len(marker) :].strip()
    # Optional packaging suffixes: ``:test 10`` or legacy `` Test 06``.
    lower_rest = rest.lower()
    if ":test" in lower_rest:
        rest = rest[: lower_rest.index(":test")]
    elif " test" in lower_rest:
        rest = rest[: lower_rest.index(" test")]
    # Drop any trailing whitespace junk; keep the first token as the id.
    return rest.strip().strip(":").split()[0] if rest.strip() else ""


def normalize_legacy_ticket_id(ticket_id: str) -> str:
    """Rewrite dirty ingested tickets (``... Test N``) to the canonical form.

    Post-fix for alerts already in SecOps without re-running the connector.
    """
    incident = extract_incident_id_from_ticket(ticket_id)
    signal = extract_signal_id_from_ticket(ticket_id)
    if incident and signal:
        return f"{VENDOR_NAME}:incident:{incident}:signal:{signal}"
    return str(ticket_id or "").strip()


def parse_alert_additional_properties(raw: Any) -> dict[str, Any]:
    """AlertCard.additional_properties is a JSON string on SecOps overview."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def incident_ids_from_soar_alert(alert: Any) -> list[str]:
    """Vega incident ids carried on one SecOps alert card."""
    props = parse_alert_additional_properties(getattr(alert, "additional_properties", None))
    vendor = str(
        getattr(alert, "device_vendor", None) or props.get("device_vendor") or props.get("deviceVendor") or ""
    ).strip()
    product = str(
        getattr(alert, "device_product", None) or props.get("device_product") or props.get("deviceProduct") or ""
    ).strip()
    is_vega = vendor.casefold() == VENDOR_NAME.casefold() or product.casefold() == DEVICE_PRODUCT.casefold()
    if vendor and product and not is_vega:
        return []
    found: list[str] = []
    seen: set[str] = set()

    def _add(value: str) -> None:
        text = str(value or "").strip()
        if text and text not in seen:
            seen.add(text)
            found.append(text)

    for candidate in (
        getattr(alert, "ticket_id", None),
        getattr(alert, "display_id", None),
        getattr(alert, "alert_group_identifier", None),
        getattr(alert, "source_grouping_identifier", None),
        getattr(alert, "identifier", None),
        props.get("ticket_id"),
        props.get("ticketId"),
        props.get("SourceGroupingIdentifier"),
        props.get("source_grouping_identifier"),
        props.get("sourceGroupingIdentifier"),
        props.get("alertGroupIdentifier"),
        props.get("alert_group_identifier"),
    ):
        _add(extract_incident_id_from_ticket(str(candidate or "")))
    plain = str(props.get("vega_incident_id") or "").strip()
    if plain:
        _add(extract_incident_id_from_ticket(plain) or plain)
    return found
