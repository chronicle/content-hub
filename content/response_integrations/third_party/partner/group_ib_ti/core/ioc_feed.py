"""`ioc/primary` records -> IoC events for the TI IoC Connector.

The feed carries about 3,000 records a
day; a network record carries exactly one element (78 % an IP, 22 % a domain, no URLs seen) with
the score **per element** and most domains unscored; a file record carries one ``hash`` object with
md5 + sha1 + sha256 and a **top-level** score that was 100 on every record. ``apply_hunting_rules``
is a no-op on this collection. The server filter ``risk_score=N`` keeps a record whose *highest*
element score is >= N - its other elements can score lower or carry no score - so a per-element prune is still
needed here; an element without a score follows ``include_unscored``, whatever the threshold.
"""

from __future__ import annotations

from typing import Any

from .case_feeds import PRIORITY_BY_NAME, get_path

IOC_COLLECTION = "ioc/primary"
# IoC type parameter value -> the exact `q` type filter (bare `q=network` is a free-text match). `all` sends no type
# filter: one walk over both kinds, each portion split by the record's own `type` (the unfiltered count is
# exactly network + file).
IOC_TYPES: dict[str, str | None] = {"network": "type:network", "file": "type:file", "all": None}
IOC_KINDS = ("network", "file")
NETWORK_ELEMENT_KEYS = ("ip", "domain", "url")
HASH_KEYS = ("sha256", "sha1", "md5")

# Documented top-level keys of an ioc/primary record per type:
# `hash` and the top-level `riskScore` exist on file records only.
_IOC_COMMON_KEYS = {
    "id",
    "seqUpdate",
    "type",
    "dateFirstSeen",
    "dateLastSeen",
    "domain",
    "url",
    "ip",
    "potentialNames",
    "malwareList",
    "threatActorList",
    "threatList",
    "tags",
    "evaluation",
    "source",
}
IOC_EXPECTED_KEYS: dict[str, frozenset[str]] = {
    "network": frozenset(_IOC_COMMON_KEYS),
    "file": frozenset(_IOC_COMMON_KEYS | {"hash", "riskScore"}),
}

RISK_LEVELS: tuple[tuple[int, str], ...] = ((90, "Critical"), (80, "High"), (50, "Medium"), (0, "Low"))
UNSCORED = "Unknown"


def risk_level(score: int | None) -> str:
    """Named band for a Group-IB risk score; ``None`` (no score) is ``Unknown``, never ``Low``."""
    if score is None:
        return UNSCORED
    for floor, name in RISK_LEVELS:
        if score >= floor:
            return name
    return "Low"


def priority_for_scores(scores: list[int | None], unscored_priority: int = PRIORITY_BY_NAME["Informative"]) -> int:
    """Case priority for a set of IoCs: the band of the highest score, ``unscored_priority`` when none is scored."""
    scored = [s for s in scores if s is not None]
    if not scored:
        return unscored_priority
    level = risk_level(max(scored))
    return PRIORITY_BY_NAME["Low"] if level == "Low" else PRIORITY_BY_NAME[level]


def _names(record: dict[str, Any], key: str) -> str:
    return ", ".join(str(x.get("name")) for x in (record.get(key) or []) if isinstance(x, dict) and x.get("name"))


def _passes(score: int | None, min_score: int | None, include_unscored: bool) -> bool:
    if score is None:
        return include_unscored
    return min_score is None or score >= min_score


def extract_iocs(
    record: dict[str, Any],
    ioc_type: str,
    *,
    min_score: int | None = None,
    include_unscored: bool = True,
) -> list[dict[str, Any]]:
    """Flat IoC events from one ``ioc/primary`` record, filtered by score.

    ``network``: one event per element of ``ip[]`` / ``domain[]`` / ``url[]`` with that element's
    score. ``file``: one event per record carrying all three hashes and the record's score.
    """
    if not isinstance(record, dict):
        return []
    base = {
        # Every ontology field on every event, empty unless it is this event's kind: the ontology screen lists the
        # fields of one sample event and takes no typed name, so a URL sample hid the rest.
        **{key: "" for key in NETWORK_ELEMENT_KEYS + HASH_KEYS},
        "record_id": record.get("id"),
        "record_type": record.get("type"),
        "first_seen": record.get("dateFirstSeen"),
        "last_seen": record.get("dateLastSeen"),
        "malware": _names(record, "malwareList"),
        "threat": _names(record, "threatList"),
        "threat_actor": _names(record, "threatActorList"),
        "tags": ", ".join(str(t) for t in (record.get("tags") or [])),
        "tlp": get_path(record, "evaluation.TLP") or get_path(record, "evaluation.tlp"),
        "admiralty_code": get_path(record, "evaluation.admiraltyCode"),
        "source": record.get("source"),
    }
    events: list[dict[str, Any]] = []
    if ioc_type == "file":
        hashes = record.get("hash") if isinstance(record.get("hash"), dict) else {}
        score = record.get("riskScore")
        values = {k: hashes.get(k) for k in HASH_KEYS if hashes.get(k)}
        if values and _passes(score, min_score, include_unscored):
            primary = next(values[k] for k in HASH_KEYS if k in values)
            events.append({
                **base,
                "ioc_type": "hash",
                "ioc": primary,
                **values,
                "risk_score": score,
                "risk_level": risk_level(score),
            })
        return events
    for key in NETWORK_ELEMENT_KEYS:
        for element in record.get(key) or []:
            if not isinstance(element, dict) or not element.get(key):
                continue
            score = element.get("riskScore")
            if _passes(score, min_score, include_unscored):
                # `ioc` is the generic value; the typed copy (`ip` / `domain` / `url`) is what the
                # ontology maps to an entity of the right kind.
                events.append({
                    **base,
                    "ioc_type": key,
                    "ioc": element[key],
                    key: element[key],
                    "risk_score": score,
                    "risk_level": risk_level(score),
                })
    return events
