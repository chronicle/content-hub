"""What an address's answer says, as an entity and an insight show it."""

from __future__ import annotations

import html
import ipaddress
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

PREFIX: str = "InternetData_"
# An anonymizer marks the entity suspicious. The rest are only shown.
SUSPICIOUS: tuple[tuple[str, str], ...] = (
    ("vpn", "VPN"),
    ("tor", "Tor"),
    ("resproxy", "Residential proxy"),
    ("dcproxy", "Datacenter proxy"),
    ("mobproxy", "Mobile proxy"),
    ("ispproxy", "ISP proxy"),
    ("pubproxy", "Public proxy"),
)
INFORMATIONAL: tuple[tuple[str, str], ...] = (
    ("relay", "Privacy relay"),
    ("hosting", "Hosting"),
    ("cdn", "CDN"),
    ("bot", "Bot"),
)
# A privacy relay's exits are shared by its users and often carry the proxy flags too. It counts as a relay alone.
NOT_FOR_RELAYS: tuple[str, ...] = ("resproxy", "dcproxy", "mobproxy", "ispproxy", "pubproxy")
# Flags a key's plan may leave out of the answer. A missing one was never checked, which is not a no.
PLAN_FLAGS: tuple[str, ...] = (
    "vpn",
    "resproxy",
    "dcproxy",
    "mobproxy",
    "ispproxy",
    "pubproxy",
    "hosting",
    "cdn",
    "bot",
)


def public_address(text: str) -> str | None:
    """The address in its usual spelling, or None for text that is none and for a private, reserved or multicast one."""
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    address = mapped or address
    # Python calls a multicast address global.
    return str(address) if address.is_global and not address.is_multicast else None


def is_suspicious(answer: SingleJson) -> bool:
    relay = answer.get("is_relay") is True
    return any(
        answer.get(f"is_{flag}") is True and not (relay and flag in NOT_FOR_RELAYS) for flag, _ in SUSPICIOUS
    )


def detections(answer: SingleJson) -> list[str]:
    return [name for flag, name in SUSPICIOUS + INFORMATIONAL if answer.get(f"is_{flag}") is True]


def is_partial(answer: SingleJson) -> bool:
    return any(answer.get(f"is_{flag}") is None for flag in PLAN_FLAGS)


def fields(answer: SingleJson) -> dict[str, str]:
    """The answer's fields by the names an analyst reads, without the ones it leaves empty."""
    location = answer.get("location") or {}
    asn = answer.get("asn") or {}
    company = answer.get("company") or {}
    abuse = answer.get("abuse") or {}
    vpn = answer.get("vpn") or {}
    found = detections(answer)
    named = {
        "Detections": ", ".join(found) or ("None of those checked" if is_partial(answer) else "None"),
        "VPN Provider": vpn.get("provider_name"),
        "Country": location.get("country_name"),
        "Country Code": location.get("country"),
        "Region": location.get("region"),
        "City": location.get("city"),
        "ASN": f"AS{asn['asn']}" if asn.get("asn") else None,
        "AS Name": asn.get("name"),
        "Company": company.get("name"),
        "Company Type": company.get("type"),
        "Abuse Contact": abuse.get("email"),
        "Hostname": answer.get("hostname"),
    }
    return {name: str(value) for name, value in named.items() if value}


def properties(answer: SingleJson) -> dict[str, str]:
    """The entity's enrichment, each key with the integration's prefix."""
    return {f"{PREFIX}{name.replace(' ', '_')}": value for name, value in fields(answer).items()}


def unchecked(answer: SingleJson, earlier: dict[str, str]) -> dict[str, str]:
    """What an earlier run found and this answer never checked, as on a key whose plan covers less, beside its own."""
    before = earlier.get(f"{PREFIX}Detections", "").split(", ")
    still = [name for flag, name in SUSPICIOUS + INFORMATIONAL if name in before and answer.get(f"is_{flag}") is None]
    if not still:
        return {}
    kept = {f"{PREFIX}Detections": ", ".join(detections(answer) + still)}
    provider = earlier.get(f"{PREFIX}VPN_Provider")
    if provider and "VPN" in still:
        kept[f"{PREFIX}VPN_Provider"] = provider
    return kept


def insight(answer: SingleJson) -> str:
    """The insight's HTML. A name in the answer can be anyone's text, so each value is escaped."""
    rows = "".join(
        f"<tr><td><b>{html.escape(name)}</b>&nbsp;&nbsp;</td><td>{html.escape(value)}</td></tr>"
        for name, value in fields(answer).items()
    )
    note = ""
    if is_partial(answer):
        note = (
            "<p>This key's plan leaves some checks out, so an address with none detected may still be a VPN or a "
            "proxy.</p>"
        )
    return f"<table>{rows}</table>{note}"
