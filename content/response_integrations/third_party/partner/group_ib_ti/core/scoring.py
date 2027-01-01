"""Risk scores and their classification.

Group-IB computes the score; the integration never derives one where the API has one:

- ``scoring/ip`` and ``scoring/domain`` (``score_ips`` / ``score_domains``) for IP addresses and
  domains - batched, validated **before** sending (one unparseable element fails the whole batch
  with HTTP 400, and IPv6 / private IPv4 come back with a meaningless 0 that nothing in the
  response distinguishes from a real 0), looked up by the key the API echoes (domains are
  lowercased and dot-stripped server-side);
- ``ioc/primary`` carries a per-element ``riskScore`` on ``ip[]`` / ``url[]`` (optional on
  ``domain[]``) and a record-level one on ``file`` records - ``source = feed``;
- hashes without a feed hit, e-mails and CVEs have no API score: ``derived`` from the hit's
  ``evaluation.severity`` or CVSS, labelled as such so an analyst can tell the two apart.

Bands follow the API's risk-score interpretation: well-known public infrastructure (public resolvers, CDNs)
routinely scores 20-35, so the actionable boundary is 60, not "above zero"; and 0 means "no
intelligence data", not "clean".
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Iterable

from .errors import UnexpectedResponseError, describe_shape

# Where a score came from (result field `score_source`).
SOURCE_API = "api"  # scoring/ip or scoring/domain
SOURCE_FEED = "feed"  # riskScore carried by the ioc/primary record or element
SOURCE_DERIVED = "derived"  # computed here from evaluation.severity or CVSS
SOURCE_NONE = "none"  # nothing to score from
SOURCE_UNAVAILABLE = (
    "unavailable"  # the route refused (tolerated 403/404/400) or answered a malformed entry: an error, not "no data"
)

# Classification bands (lower bound inclusive).
UNKNOWN = "Unknown"  # 0 or no score: no data - NOT benign
LOW = "Low"
SUSPICIOUS = "Suspicious"
HIGH = "High"
MALICIOUS = "Malicious"
BANDS: tuple[tuple[int, str], ...] = ((80, MALICIOUS), (60, HIGH), (40, SUSPICIOUS), (1, LOW))

# The default `Suspicious threshold` of the enrichment actions: the High band's lower bound.
DEFAULT_SUSPICIOUS_THRESHOLD = 60

# Severity of a compromised/* or report record -> derived score. The values are the band floors,
# so a red record classifies as Malicious and a green one as Low.
SEVERITY_SCORES: dict[str, int] = {"red": 80, "orange": 60, "yellow": 40, "green": 20}

# The recommended batch size; the server accepts at least 120 and 1,000 was seen.
SCORING_BATCH_SIZE = 50


@dataclass(frozen=True, slots=True)
class Score:
    value: int | None
    source: str
    note: str | None = None

    @property
    def classification(self) -> str:
        return classify_score(self.value)

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": self.value,
            "score_source": self.source,
            "classification": self.classification,
            "score_note": self.note,
        }


NO_SCORE = Score(None, SOURCE_NONE)


def classify_score(score: int | None) -> str:
    if score is None or score <= 0:
        return UNKNOWN
    for floor, label in BANDS:
        if score >= floor:
            return label
    return UNKNOWN


def is_suspicious(score: int | None, threshold: int) -> bool:
    return score is not None and score > 0 and score >= threshold


def derived_from_severity(severity: Any) -> Score:
    value = SEVERITY_SCORES.get(str(severity).lower()) if severity else None
    if value is None:
        return Score(None, SOURCE_NONE, "the record carries no evaluation.severity")
    return Score(value, SOURCE_DERIVED, f"from evaluation.severity = {severity}")


def derived_from_cvss(cvss: Any) -> Score:
    try:
        base = float(cvss)
    except (TypeError, ValueError):
        return Score(None, SOURCE_NONE, "the record carries no CVSS score")
    return Score(max(0, min(100, round(base * 10))), SOURCE_DERIVED, f"CVSS {base} x 10")


# Address space Group-IB can have no intelligence on (the API answers a meaningless 0 for it).
# Listed explicitly rather than via ``is_global``: Python also classes the documentation ranges
# (TEST-NET-1/2/3) as non-global, and those must stay sendable - the fixtures live there.
_NON_ROUTABLE = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
]


INTERNAL_IP_REASON = "private, loopback or link-local address: Group-IB has no intelligence on it"
# IPv6 space that never leaves a site: unique local addresses (RFC 4193) and the deprecated site-local range
# (RFC 3879). Loopback, link-local, multicast and the unspecified address are read off the address itself. Not
# ``is_private``: on 3.11 it also covers the documentation prefix 2001:db8::/32, which the tests use as a global
# address.
_INTERNAL_V6 = (
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fec0::/10"),
    ipaddress.ip_network("64:ff9b:1::/48"),  # local-use NAT64 prefix (RFC 8215): internal by definition
    ipaddress.ip_network("100::/64"),  # discard-only prefix (RFC 6666)
)
# IPv6 forms that carry an IPv4 address inside follow the IPv4 rule: the
# well-known NAT64 prefix (RFC 6052) and the deprecated IPv4-compatible form hold it in the low 32 bits; 6to4 in
# bits 16-47 (`sixtofour`); the IPv4-mapped form is read off `ipv4_mapped`.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_V4_COMPATIBLE = ipaddress.ip_network("::/96")


def _embedded_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address.sixtofour is not None:
        return address.sixtofour
    if address in _NAT64 or address in _V4_COMPATIBLE:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return None


def internal_ip_reason(value: str) -> str | None:
    """Why ``value`` is an internal identifier no lookup or search may send out;
    ``None`` for a global address of either version. An IPv4-mapped IPv6 address follows the IPv4 rule. A range
    (CIDR) is "not an IP address" - the actions never let one this far."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "not an IP address"
    if address.version == 6:
        internal = (
            address.is_loopback
            or address.is_link_local
            or address.is_unspecified
            or address.is_multicast
            or any(address in network for network in _INTERNAL_V6)
        )
        if internal:
            return INTERNAL_IP_REASON
        embedded = _embedded_ipv4(address)
        if embedded is None:
            return None
        address = embedded
    return INTERNAL_IP_REASON if any(address in network for network in _NON_ROUTABLE) else None


def unsupported_ip_reason(value: str) -> str | None:
    """Why ``scoring/ip`` must not be asked about ``value``; ``None`` when it is a public IPv4."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "not an IP address"
    if address.version != 4:
        return "IPv6 is not supported by scoring/ip (the API answers a meaningless 0)"
    return internal_ip_reason(value)


# Name space that never reaches the public DNS (RFC 6762 .local, RFC 6761 .localhost, RFC 8375
# home.arpa, the ICANN-reserved and conventional intranet suffixes). Group-IB has no intelligence
# on it; the documentation TLDs (.example, .invalid, .test) are deliberately absent - fixtures.
_INTERNAL_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".intranet",
    ".lan",
    ".home",
    ".home.arpa",
    ".corp",
    ".private",
)


def unsupported_domain_reason(value: str) -> str | None:
    """Why ``scoring/domain`` and ``ioc/primary`` must not be asked about ``value``; ``None`` for a public name."""
    key = normalize_domain(value)
    if not key or "." not in key or key.endswith(_INTERNAL_SUFFIXES) or key == "localhost":
        return "internal or single-label host name: Group-IB has no intelligence on it"
    return None


def normalize_domain(value: str) -> str:
    """The key ``scoring/domain`` echoes: lowercase, no trailing dot."""
    return value.strip().lower().rstrip(".")


def batches(values: list[str]) -> Iterable[list[str]]:
    for start in range(0, len(values), SCORING_BATCH_SIZE):
        yield values[start : start + SCORING_BATCH_SIZE]


def _items(endpoint: str, body: Any) -> dict[str, Any]:
    """The ``items`` map of a scoring response, or an ``UnexpectedResponseError`` naming the shape."""
    if not isinstance(body, dict) or not isinstance(body.get("items"), dict):
        # A dict is described by counts: with the envelope dropped its keys would be the indicators.
        if isinstance(body, dict):
            shape = (
                f"an object with {len(body)} key(s) and {'an' if 'items' in body else 'no'} 'items' "
                f"{type(body.get('items')).__name__ if 'items' in body else 'map'}"
            )
        else:
            shape = describe_shape(body)
        raise UnexpectedResponseError(
            f"Group-IB API answered {endpoint} with {shape} instead of an object with an 'items' map; the API may have "
            f"changed."
        )
    return body["items"]


def _score_of(entry: Any) -> int | None:
    # The API types riskScore as an integer 0-100; a float is accepted and truncated, nothing else is.
    if (
        isinstance(entry, dict)
        and isinstance(entry.get("riskScore"), (int, float))
        and not isinstance(entry.get("riskScore"), bool)
    ):
        return int(entry["riskScore"])
    return None


def _check_echo(endpoint: str, items: dict[str, Any], batch: list[str]) -> None:
    """The API echoes every value it is sent (valid values are never
    missing; no-data is riskScore 0). A batch with none of its keys echoed is a misroute (the legacy
    alias answers an empty map) or a changed API, never "no data" for everything."""
    if batch and not any(key in items for key in batch):
        # Counts only: the map's keys are indicator values and must not reach run history or the log.
        shape = f"{len(items)} other key(s)" if items else "an empty map"
        raise UnexpectedResponseError(
            f"Group-IB API answered {endpoint} with none of the {len(batch)} value(s) it was sent echoed back "
            f"({shape}); "
            "the API echoes every value, so this is a misroute, a changed API or a key form it normalises differently "
            "(e.g. an internationalised name)."
        )


def _entry_score(endpoint: str, items: dict[str, Any], key: str) -> Score:
    """The ``Score`` for one echoed key. A single absent key beside echoed ones is kept as "no data"
    (by the API's contract it never happens; a normalisation mismatch would look like this); a present
    entry without an integer ``riskScore`` is API drift and must not read as "no data" - it is
    ``unavailable``, named by type and key names only (never the value)."""
    if key not in items:
        return Score(
            None,
            SOURCE_NONE,
            f"{endpoint} did not echo this value: no score (the API echoes every value it is sent, so treated as no "
            f"data)",
        )
    entry = items[key]
    score = _score_of(entry)
    if score is not None:
        return Score(score, SOURCE_API)
    risk = type(entry.get("riskScore")).__name__ if isinstance(entry, dict) and "riskScore" in entry else "absent"
    return Score(
        None,
        SOURCE_UNAVAILABLE,
        f"{endpoint} answered an entry of unexpected shape for this value ({describe_shape(entry)}, riskScore {risk}); "
        f"the API may have changed",
    )


def score_ips(poller: Any, values: Iterable[str]) -> dict[str, Score]:
    """``{value: Score}`` for every value, via ``scoring/ip`` for the public IPv4 ones."""
    scores: dict[str, Score] = {}
    to_send: list[str] = []
    for value in dict.fromkeys(v.strip() for v in values):
        reason = unsupported_ip_reason(value)
        if reason:
            scores[value] = Score(None, SOURCE_NONE, reason)
        else:
            to_send.append(value)
    for batch in batches(to_send):
        items = _items("scoring/ip", poller.get_ip_scoring(batch))
        _check_echo("scoring/ip", items, batch)
        for value in batch:
            scores[value] = _entry_score("scoring/ip", items, value)
    return scores


def score_domains(poller: Any, values: Iterable[str]) -> dict[str, Score]:
    """``{value: Score}`` for every value, via ``scoring/domain``; looked up by the normalised key."""
    wanted: dict[str, str] = {}
    scores: dict[str, Score] = {}
    for value in dict.fromkeys(v.strip() for v in values):
        if not value:
            continue
        reason = unsupported_domain_reason(value)
        if reason:
            scores[value] = Score(None, SOURCE_NONE, reason)
        else:
            wanted[value] = normalize_domain(value)
    for batch in batches(sorted(set(wanted.values()))):
        items = _items("scoring/domain", poller.get_domain_scoring(batch))
        _check_echo("scoring/domain", items, batch)
        for value, key in wanted.items():
            if key in batch:
                scores[value] = _entry_score("scoring/domain", items, key)
    return scores
