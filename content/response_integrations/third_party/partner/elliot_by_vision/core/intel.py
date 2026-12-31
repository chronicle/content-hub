"""Reads Vision IP and domain profiles into the facts the actions write: risk, role, class tags and flags.

The rules match the Elliot by Vision Microsoft Sentinel solution, so a case gets the same tags on both platforms.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from TIPCommon.types import SingleJson

from .constants import C2_FAMILIES, C2_TAGS, TAG_NAME_MAX, TAG_PREFIX

RISK_UNRATED = "UNRATED"
BEHAVIOUR_EXPLOIT = "exploit-specific"
BEHAVIOUR_SCANNING = "generic-scanning"
BEHAVIOUR_NONE = "none-observed"


@dataclass(slots=True)
class IpFacts:
    """What the Vision profile says about one address, reduced to the facts the assessment uses."""

    value: str
    risk: str
    owner: str
    owner_type: str
    asn: str
    country: str
    role: str
    class_tags: list[tuple[int, str]]
    risk_tags: list[str]
    high: bool
    suspicious: bool
    tor: bool
    explicit: bool
    relay: bool
    halo: bool
    behaviour: str
    behaviour_line: str
    c2_family: str
    pulse_detected: bool
    pulse_last_seen: str
    scanner_detected: bool
    scanner_last_seen: str


@dataclass(slots=True)
class DomainFacts:
    """What the Vision profile says about one domain, reduced to the facts the assessment uses."""

    value: str
    risk: str
    dga_score: float | None
    tags: list[str]
    hosting: list[str]
    registrar: str
    a_records: int
    certificates: int
    class_tags: list[tuple[int, str]]
    high: bool
    suspicious: bool


# ------------------------------------------------------------------- helpers


def _dict(value: Any) -> SingleJson:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _lower_set(values: list[Any]) -> set[str]:
    return {_text(v).lower() for v in values if _text(v)}


def _tag_value(tags: list[Any], key: str) -> str:
    """Value of the first `key=value` tag, e.g. scanner-name=censys."""
    prefix = f"{key}="
    for tag in tags:
        text = _text(tag)
        if text.lower().startswith(prefix):
            return text[len(prefix) :].strip()
    return ""


def _capitalise(text: str) -> str:
    return text[:1].upper() + text[1:] if text else ""


def _short(name: str) -> str:
    """The name as it appears inside a tag: before any ' (', at most 28 characters."""
    return name.replace("&amp;", "&").split(" (")[0].strip()[:TAG_NAME_MAX].strip()


def class_tag(rank: int, label: str, name: str = "") -> tuple[int, str]:
    """A ranked case tag; a lower rank is a stronger signal."""
    short = _short(name)
    return rank, f"{TAG_PREFIX}{label}" + (f" ({short})" if short else "")


def is_public_ip(value: str) -> bool:
    """Whether the value is a globally routable unicast address."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


def normalise_domain(value: str) -> str:
    """Lower-case a domain and strip whitespace and the trailing dot."""
    domain = value.strip().lower().replace("[.]", ".").replace("(.)", ".").rstrip(".")
    if not domain or "." not in domain or " " in domain or "/" in domain or ":" in domain:
        return ""
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    return ""


# -------------------------------------------------------------------- IP facts


@dataclass(slots=True)
class _IpSignals:
    """The anonymity, hosting and ownership flags of an IP profile."""

    tor: bool
    vpn: bool
    vpn_exit: bool
    vpn_vendors: list[str]
    resi: bool
    resi_providers: list[str]
    dc_proxy: bool
    dc_vendors: list[str]
    icloud: bool
    anonymizer: bool
    datacenter: bool
    mobile: bool
    halo: bool

    @property
    def relay(self) -> bool:
        return self.vpn or self.resi or self.dc_proxy or self.icloud or self.anonymizer


@dataclass(slots=True)
class _IpContext:
    """The parsed blocks of an IP profile that the class tags are derived from."""

    risk: str
    owner: str
    tags: list[Any]
    detail_tags: set[str]
    all_tags: set[str]
    scanner: SingleJson
    behaviour: str
    signals: _IpSignals


def read_ip_profile(value: str, profile: SingleJson) -> IpFacts:
    """Reduce a Vision IP profile to the facts the assessment uses."""
    risk_block = _dict(profile.get("risk"))
    pulse = _dict(profile.get("pulse_activity"))
    entity = _dict(profile.get("entity"))
    infra = _dict(profile.get("infrastructure"))
    location = _dict(profile.get("location"))
    tags = _list(profile.get("tags"))
    details = [_dict(d) for d in _list(risk_block.get("details"))]
    scanner = _dict(profile.get("scanner_activity"))
    detail_tags = _lower_set([d.get("tag") for d in details])
    profile_tags = _lower_set(tags)
    behaviour, behaviour_line = _behaviour(scanner)
    signals = _ip_signals(profile, profile_tags)
    context = _IpContext(
        risk=_text(risk_block.get("latest_risk")).upper() or RISK_UNRATED,
        owner=_text(entity.get("name")) or _text(infra.get("isp")),
        tags=tags,
        detail_tags=detail_tags,
        all_tags=detail_tags | profile_tags,
        scanner=scanner,
        behaviour=behaviour,
        signals=signals,
    )
    return IpFacts(
        value=value,
        risk=context.risk,
        owner=context.owner,
        owner_type=_text(entity.get("type")),
        asn=_text(infra.get("asn")),
        country=_text(location.get("country_code")),
        role=_role(signals),
        class_tags=_class_tags(context),
        risk_tags=sorted(detail_tags),
        high=context.risk == "HIGH",
        suspicious=context.risk == "SUSPICIOUS",
        tor=signals.tor,
        explicit=any(_text(d.get("score")).upper() == "HIGH" for d in details),
        relay=signals.relay,
        halo=signals.halo,
        behaviour=behaviour,
        behaviour_line=behaviour_line,
        c2_family=_c2_family(context.all_tags),
        pulse_detected=pulse.get("detected") is True,
        pulse_last_seen=_text(pulse.get("last_seen")),
        scanner_detected=scanner.get("detected") is True,
        scanner_last_seen=_text(scanner.get("last_seen")),
    )


def _ip_signals(profile: SingleJson, profile_tags: set[str]) -> _IpSignals:
    attributes = _dict(profile.get("ip_attributes"))
    anonymizer = _dict(profile.get("anonymizer"))
    vpn = _dict(anonymizer.get("commercial_vpn"))
    dc_proxy = _dict(anonymizer.get("datacenter_proxy"))
    resi = _dict(profile.get("residential_proxy"))
    return _IpSignals(
        tor=attributes.get("tor_exit_node") is True,
        vpn=vpn.get("is_commercial_vpn") is True,
        vpn_exit="EXIT" in [_text(n).upper() for n in _list(vpn.get("node_types"))],
        vpn_vendors=[_text(v) for v in _list(vpn.get("vendors"))],
        resi=resi.get("is_residential_proxy") is True,
        resi_providers=[_text(p) for p in _list(resi.get("providers"))],
        dc_proxy=dc_proxy.get("is_datacenter_proxy") is True,
        dc_vendors=[_text(v) for v in _list(dc_proxy.get("vendors"))],
        icloud=attributes.get("icloud_private_relay") is True,
        anonymizer=anonymizer.get("is_anonymizer") is True,
        datacenter=attributes.get("is_datacenter") is True,
        mobile=attributes.get("is_mobile") is True,
        halo="halo" in profile_tags or any(t.startswith("halo_entity=") for t in profile_tags),
    )


def _c2_family(all_tags: set[str]) -> str:
    return next((name for tag, name in C2_FAMILIES if tag in all_tags), "")


def _halo_tag(context: _IpContext) -> tuple[int, str]:
    return class_tag(7, "Halo", _capitalise(_tag_value(context.tags, "halo_entity") or context.owner))


def _primary_class(context: _IpContext) -> tuple[int, str] | None:
    """The one class that best describes the address, by rank."""
    detail_tags, signals = context.detail_tags, context.signals
    scanner_name = _capitalise(_tag_value(context.tags, "scanner-name") or _text(context.scanner.get("scanner_name")))
    if detail_tags & set(C2_TAGS):
        return class_tag(1, "C2", _c2_family(context.all_tags))
    if context.behaviour == BEHAVIOUR_EXPLOIT:
        return class_tag(2, "Exploit attempts", _first_exploit(context.scanner))
    if "noisy-scanner" in detail_tags:
        return class_tag(3, "Noisy scanner", scanner_name)
    if "scanner" in detail_tags or context.behaviour == BEHAVIOUR_SCANNING:
        return class_tag(3, "Scanner", scanner_name)
    if signals.tor:
        return (4, f"{TAG_PREFIX}Tor exit")
    if signals.vpn:
        return class_tag(5, "Anonymizer", _first(signals.vpn_vendors))
    if signals.resi:
        return class_tag(5, "Residential proxy", _first(signals.resi_providers))
    if signals.dc_proxy:
        return class_tag(5, "Datacenter proxy", _first(signals.dc_vendors))
    if signals.icloud:
        return (6, f"{TAG_PREFIX}iCloud Private Relay")
    if signals.halo:
        return _halo_tag(context)
    if context.risk == "HIGH":
        return class_tag(6, "High-risk", context.owner)
    return None


def _class_tags(context: _IpContext) -> list[tuple[int, str]]:
    """The primary class plus every anonymity and ownership class that also applies."""
    signals = context.signals
    primary = _primary_class(context)
    class_tags = [primary] if primary else []
    if signals.tor:
        class_tags.append((4, f"{TAG_PREFIX}Tor exit"))
    if signals.vpn:
        class_tags.append(class_tag(5, "Anonymizer", _first(signals.vpn_vendors)))
    if signals.resi:
        class_tags.append(class_tag(5, "Residential proxy", _first(signals.resi_providers)))
    if signals.halo:
        class_tags.append(_halo_tag(context))
    return list(dict.fromkeys(class_tags))


def _first(values: list[str]) -> str:
    return values[0] if values else ""


def _role(signals: _IpSignals) -> str:
    parts: list[str] = []
    if signals.tor:
        parts.append("Tor exit node")
    if signals.vpn:
        exit_node = " exit" if signals.vpn_exit else ""
        parts.append(f"Commercial VPN{exit_node} ({', '.join(signals.vpn_vendors)})")
    if signals.resi:
        parts.append(f"Residential proxy ({', '.join(signals.resi_providers)})")
    if signals.dc_proxy:
        parts.append("Datacenter proxy")
    if signals.icloud:
        parts.append("iCloud Private Relay")
    if signals.anonymizer and not signals.vpn and not signals.tor:
        parts.append("Anonymizer")
    if signals.datacenter:
        parts.append("Datacenter / hosting")
    if signals.mobile:
        parts.append("Mobile network")
    if signals.halo:
        parts.append("Halo (known owner)")
    return "; ".join(parts)


def _first_exploit(scanner: SingleJson) -> str:
    for item in _list(scanner.get("exploited_cves")):
        if isinstance(item, dict):
            return _text(item.get("cve")) or _text(item.get("product"))
        if _text(item):
            return _text(item)
    return ""


def _exploit_names(scanner: SingleJson, limit: int = 5) -> list[str]:
    names: list[str] = []
    for item in _list(scanner.get("exploited_cves"))[:limit]:
        name = (_text(item.get("cve")) or _text(item.get("product"))) if isinstance(item, dict) else _text(item)
        if name:
            names.append(name)
    return names


def _behaviour(scanner: SingleJson) -> tuple[str, str]:
    if scanner.get("detected") is not True:
        return (
            BEHAVIOUR_NONE,
            "No sensor activity observed for this address in the last 30 days "
            "(absence of observation, not proof of inactivity).",
        )
    events = scanner.get("events") or 0
    last_seen = (_text(scanner.get("last_seen")) or "-")[:10]
    if _list(scanner.get("exploited_cves")):
        return (
            BEHAVIOUR_EXPLOIT,
            f"Exploit-specific activity on Vision sensors: {', '.join(_exploit_names(scanner))}; {events} events, "
            f"last seen {last_seen}. An attempt observed on sensors, not evidence of success against this estate.",
        )
    probed = [_text(p) for p in _list(scanner.get("products_probed"))[:5] if _text(p)]
    probing = f", probing {', '.join(probed)}" if probed else ""
    return (
        BEHAVIOUR_SCANNING,
        f"Generic scanning on Vision sensors: {events} events over {scanner.get('ports_scanned') or 0} port(s)"
        f"{probing}, last seen {last_seen}. No exploit-specific behaviour observed; "
        "a noisy scanner can still be hostile.",
    )


# ---------------------------------------------------------------- domain facts


def read_domain_profile(value: str, profile: SingleJson) -> DomainFacts:
    """Reduce a Vision domain profile to the facts the assessment uses."""
    risk_block = _dict(profile.get("risk"))
    risk = _text(risk_block.get("score")).upper() or RISK_UNRATED
    whois = profile.get("whois")
    registrar = _text(whois.get("registrar")) if isinstance(whois, dict) else ""
    hosting: list[str] = []
    for provider in _list(_dict(profile.get("domain_infrastructure")).get("hosting_provider")):
        if isinstance(provider, dict) and _text(provider.get("name")):
            countries = "/".join(_text(c) for c in _list(provider.get("countries")) if _text(c))
            hosting.append(f"{_text(provider.get('name'))} ({countries})" if countries else _text(provider.get("name")))
        elif _text(provider):
            hosting.append(_text(provider))
    dga = risk_block.get("dga_score")
    class_tags = [class_tag(2, "High-risk domain", registrar)] if risk == "HIGH" else []
    return DomainFacts(
        value=value,
        risk=risk,
        dga_score=float(dga) if isinstance(dga, (int, float)) else None,
        tags=[_text(t) for t in _list(profile.get("tags")) if _text(t)],
        hosting=hosting,
        registrar=registrar,
        a_records=len(_list(_dict(profile.get("dns")).get("a_records"))),
        certificates=len(_list(profile.get("ssl_certs"))),
        class_tags=class_tags,
        high=risk == "HIGH",
        suspicious=risk == "SUSPICIOUS",
    )


def domain_profile_matches(value: str, profile: SingleJson) -> bool:
    """Whether the profile returned is for the domain asked about."""
    return _text(profile.get("domain")).lower() == value.lower() and bool(profile.get("risk"))
