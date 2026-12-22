"""Entity enrichment fields, JSON results and insights for Enrich IP and Enrich Domain."""

from __future__ import annotations

import html
import urllib.parse

from TIPCommon.types import SingleJson

from .constants import ELLIOT_BUTTON_STYLE, ELLIOT_DOMAIN_URL, ELLIOT_IP_URL, ENRICHMENT_PREFIX, TAG_PREFIX
from .intel import DomainFacts, IpFacts


def _prefixed(data: dict[str, object]) -> dict[str, str]:
    """Entity properties as ElliotbyVision_<key>, without empty values."""
    result: dict[str, str] = {}
    for key, value in data.items():
        if value is None or value == "" or value == []:
            continue
        if isinstance(value, bool):
            text = "true" if value else "false"
        elif isinstance(value, list):
            text = ", ".join(str(v) for v in value)
        else:
            text = str(value)
        result[f"{ENRICHMENT_PREFIX}_{key}"] = text
    return result


def ip_class(facts: IpFacts) -> str:
    """The highest-priority Vision class for an address, or an empty string."""
    ranked = sorted(t for t in facts.class_tags if t[0] != 9)
    return ranked[0][1].removeprefix(TAG_PREFIX) if ranked else ""


def ip_link(value: str) -> str:
    """Link to the address in Elliot."""
    return ELLIOT_IP_URL + urllib.parse.quote(value, safe="")


def domain_link(value: str) -> str:
    """Link to the domain in Elliot."""
    return ELLIOT_DOMAIN_URL + urllib.parse.quote(value, safe="")


def ip_result(facts: IpFacts) -> SingleJson:
    """The JSON result for one enriched address."""
    return {
        "risk": facts.risk,
        "class": ip_class(facts),
        "role": facts.role,
        "owner": facts.owner,
        "owner_type": facts.owner_type,
        "asn": facts.asn,
        "country": facts.country,
        "risk_tags": facts.risk_tags,
        "c2_family": facts.c2_family,
        "tor_exit": facts.tor,
        "relay": facts.relay,
        "halo": facts.halo,
        "behaviour": facts.behaviour,
        "behaviour_summary": facts.behaviour_line,
        "pulse_detected": facts.pulse_detected,
        "pulse_last_seen": facts.pulse_last_seen,
        "scanner_detected": facts.scanner_detected,
        "scanner_last_seen": facts.scanner_last_seen,
        "elliot_link": ip_link(facts.value),
    }


def ip_properties(facts: IpFacts) -> dict[str, str]:
    """Entity enrichment fields for one address, prefixed with the integration name."""
    result = ip_result(facts)
    result.pop("behaviour_summary")
    return _prefixed(result)


def domain_result(facts: DomainFacts) -> SingleJson:
    """The JSON result for one enriched domain."""
    return {
        "risk": facts.risk,
        "class": "High-risk domain" if facts.high else "",
        "dga_score": facts.dga_score,
        "tags": facts.tags,
        "hosting": facts.hosting,
        "registrar": facts.registrar,
        "a_records": facts.a_records,
        "certificates": facts.certificates,
        "elliot_link": domain_link(facts.value),
    }


def domain_properties(facts: DomainFacts) -> dict[str, str]:
    """Entity enrichment fields for one domain, prefixed with the integration name."""
    return _prefixed(domain_result(facts))


def ip_insight(facts: IpFacts) -> str:
    """The entity insight for one address, with every value HTML-escaped."""
    esc = html.escape
    lines = [
        f"<b>Risk</b> {esc(facts.risk)}" + (f" &middot; <b>{esc(ip_class(facts))}</b>" if ip_class(facts) else ""),
        f"<b>Owner</b> {esc(facts.owner or 'unknown')}"
        + (f" (AS{esc(facts.asn)})" if facts.asn else "")
        + (f" &middot; {esc(facts.country)}" if facts.country else ""),
    ]
    if facts.role:
        lines.append(f"<b>Role</b> {esc(facts.role)}")
    lines.append(f"<b>Sensors</b> {esc(facts.behaviour_line)}")
    if facts.risk_tags:
        lines.append(f"<b>Signals</b> {esc(', '.join(facts.risk_tags[:12]))}")
    lines.append(
        f'<a href="{esc(ip_link(facts.value), quote=True)}" target="_blank" rel="noopener noreferrer" '
        f'style="{ELLIOT_BUTTON_STYLE}">Open in Elliot</a>'
    )
    return "<br>".join(lines)


def domain_insight(facts: DomainFacts) -> str:
    """The entity insight for one domain, with every value HTML-escaped."""
    esc = html.escape
    lines = [
        f"<b>Risk</b> {esc(facts.risk)}" + (" &middot; <b>High-risk domain</b>" if facts.high else ""),
        f"<b>Tags</b> {esc(', '.join(facts.tags[:12]) or 'none')}",
        f"<b>DGA score</b> {'-' if facts.dga_score is None else f'{facts.dga_score:.2f}'} &middot; "
        f"{facts.a_records} A records &middot; {facts.certificates} certificates",
    ]
    if facts.hosting:
        lines.append(f"<b>Hosting</b> {esc(', '.join(facts.hosting[:5]))}")
    if facts.registrar:
        lines.append(f"<b>Registrar</b> {esc(facts.registrar)}")
    lines.append(
        f'<a href="{esc(domain_link(facts.value), quote=True)}" target="_blank" rel="noopener noreferrer" '
        f'style="{ELLIOT_BUTTON_STYLE}">Open in Elliot</a>'
    )
    return "<br>".join(lines)
