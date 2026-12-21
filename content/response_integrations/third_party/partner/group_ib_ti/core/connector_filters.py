"""The TI Collection Connector's per-collection server filters and its osi/vulnerability rules.

- **One allow-list** (``COLLECTION_FILTERS``) decides what is sent: a filter that does not belong to the polled
  collection is never sent, never validated, and logged once per run at WARNING - the server would ignore it anyway,
  the allow-list keeps the wire and the fingerprint clean. "Set" means "differs from its own
  YAML default", so the defaults on an existing instance send nothing and warn nothing.
- Every value is validated and **re-formatted by us** before any request: the operator's text never reaches the wire or
  a log line. A bad value of an applicable filter fails start-up.
- ``apply_has_exploit`` is ``1`` or omitted - ``0`` returns only the records **without** an exploit.
- ``osi/vulnerability`` is always read through the hunting-rule view (``CONNECTOR_FORCED_SCOPE``): the global
  view (102,493 records / 30 days) is never requested; this set is the connector's own, never ``EXPLICITLY_SCOPED``.
- The applied filters join the feed fingerprint only when there are any, so an instance without filters keeps its
  fingerprint without filters. A change that only narrows resumes the stored position; anything else restarts.

Nothing here logs a record value; the parsers never log at all.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .connector_common import feed_fingerprint
from .errors import ParameterError

VULN = "osi/vulnerability"
ACC = "compromised/account_group"
BREACHED = "compromised/breacheddb"
SPD = "compromised/spd"

# Collections the connector reads through the hunting-rule view whatever `Apply hunting rules` says.
CONNECTOR_FORCED_SCOPE: frozenset[str] = frozenset({VULN})
FORCED_SCOPE_INFO = "{} always uses the hunting-rule view"
# Connector page sizes below Config.CONNECTOR_PORTION_LIMIT. osi/vulnerability: records are heavy (hundreds of KB), a
# 25-record page can come close to the byte cap - FeedWalk steps down from there (10, 3, 1).
CONNECTOR_PORTION_LIMITS: dict[str, int] = {VULN: 25}


@dataclass(frozen=True, slots=True)
class Filter:
    """One connector filter. ``name`` is the YAML parameter name, and the one name messages use (it starts with the
    collection the filter belongs to; the content hub takes letters, digits, hyphens and spaces only in a parameter
    name). ``default`` equals the YAML ``default_value``."""

    name: str
    collection: str
    default: Any
    kind: str  # "bool" | "text"

    @property
    def param(self) -> str:
        return self.name


FILTERS: tuple[Filter, ...] = (
    Filter("Account Credential Source", ACC, "All", "text"),
    Filter("Account Probable Corporate Access Only", ACC, False, "bool"),
    Filter("Breached DB Only With Password", BREACHED, False, "bool"),
    Filter("SPD Type", SPD, "", "text"),
    Filter("Vulnerability Only With Exploit", VULN, True, "bool"),
    Filter("Vulnerability Minimum CVSS", VULN, "", "text"),
)

# The one allow-list - the wire parameters each collection may carry.
COLLECTION_FILTERS: dict[str, frozenset[str]] = {
    ACC: frozenset({"unique", "combolist", "probable_corporate_access"}),
    BREACHED: frozenset({"has_password"}),
    SPD: frozenset({"type"}),
    VULN: frozenset({"apply_has_exploit", "q"}),
}

FOREIGN_FILTER = "{} applies to {} only; this connector polls {}: not applied"

# -- value parsing ------------------------------------------------------------------------------------------

CVSS_RANGE = "Vulnerability Minimum CVSS must be a number from 0.1 to 10 (e.g. 7 or 7.5)"
_CVSS = re.compile(r"[0-9]{1,2}(?:\.[0-9]{1,2})?")  # ASCII digits only, no sign, no exponent
_CVSS_COMMA = re.compile(r"([0-9]{1,2}),([0-9]{1,2})")


def parse_min_cvss(text: Any) -> str | None:
    """The canonical score (``7``, ``7.5``; ``7.0`` -> ``7``, ``7.50`` -> ``7.5``) or ``None`` for empty. ``0.1 <= n <=
    10``;
    a comma decimal is refused with the dot advice, anything else with ``CVSS_RANGE`` - the input is never echoed beyond
    its digits. Records without CVSS (``mergedCvss`` 0) do not pass any minimum."""
    value = "" if text is None else str(text).strip()
    if not value:
        return None
    comma = _CVSS_COMMA.fullmatch(value)
    if comma:
        # The advice names the dot form only when that form is itself accepted; else the range message.
        dotted = _canonical_cvss("{}.{}".format(comma.group(1), comma.group(2)))
        if dotted is None:
            raise ParameterError(CVSS_RANGE)
        raise ParameterError(
            "Vulnerability Minimum CVSS takes a dot as the decimal separator: use a dot: {}".format(dotted)
        )
    canonical = _canonical_cvss(value)
    if canonical is None:
        raise ParameterError(CVSS_RANGE)
    return canonical


def _canonical_cvss(value: str) -> str | None:
    """The canonical form of an accepted score, ``None`` when it is not one: ASCII digits, at most two decimals, and the
    published contract 0.1-10 (``0.05`` is refused, not sent)."""
    if not _CVSS.fullmatch(value):
        return None
    whole, _, fraction = value.partition(".")
    fraction = fraction.rstrip("0")
    canonical = str(int(whole)) + ("." + fraction if fraction else "")
    return canonical if 0.1 <= float(canonical) <= 10 else None


def cvss_query(canonical: str) -> str:
    """The `q` the server filters on (`mergedCvss`, exact); built from our canonical number only."""
    return "cvss_score:>={}".format(canonical)


# The server's types (case-insensitive; per-type counts sum to the unfiltered count).
SPD_TYPES: tuple[str, ...] = (
    "QR Payment String",
    "Bank Account Number",
    "Mobile Number",
    "Cryptocurrency Wallet",
    "Bank Card",
    "IBAN",
    "Email",
    "Unknown",
)
# The spelling ciaops 3.2.1 carried, which the server answers 400 (3.4.0 has the server's): still mapped, with an INFO
# line.
SPD_TYPE_ALIASES: dict[str, str] = {"banking account number": "Bank Account Number"}
_SPD_BY_KEY = {t.casefold(): t for t in SPD_TYPES}


def _key(text: Any) -> str:
    return " ".join(str(text if text is not None else "").split()).casefold()


def parse_spd_type(text: Any) -> tuple[str, bool]:
    """``(server spelling, aliased)``: whitespace-collapsed, case-insensitive; ciaops's ``Banking Account Number`` maps
    to
    ``Bank Account Number``. Anything else fails, listing the accepted types (never the input)."""
    key = _key(text)
    if key in _SPD_BY_KEY:
        return _SPD_BY_KEY[key], False
    if key in SPD_TYPE_ALIASES:
        return SPD_TYPE_ALIASES[key], True
    raise ParameterError("SPD Type must be empty or one of: {}".format(", ".join(SPD_TYPES)))


CREDENTIAL_SOURCES: dict[str, dict[str, str]] = {
    "All": {},
    "Unique only": {"unique": "1"},
    "Combo-list only": {"combolist": "1"},  # never 0: the flags at 0 are no-ops
}
_CREDENTIAL_BY_KEY = {k.casefold(): v for k, v in CREDENTIAL_SOURCES.items()}


def parse_credential_source(text: Any) -> dict[str, str]:
    key = _key(text)
    if key not in _CREDENTIAL_BY_KEY:
        raise ParameterError("Account Credential Source must be one of: {}".format(", ".join(CREDENTIAL_SOURCES)))
    return dict(_CREDENTIAL_BY_KEY[key])


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return bool(value)


def _is_set(f: Filter, value: Any) -> bool:
    """A filter is "set" when its value differs from its own YAML default."""
    if value is None:
        return False
    if f.kind == "bool":
        return _as_bool(value) != f.default
    return _key(value) != _key(f.default)


# -- what is sent -------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AppliedFilters:
    """``pairs``: every wire parameter -> our formatted value (``q`` included); ``query``: the ``q`` value (FeedWalk's
    own
    argument); ``extra_params``: the rest (FeedWalk ``extra_params``); ``text``: ``k=v; k=v`` sorted - what the event's
    ``filters_applied`` and the log line carry."""

    pairs: dict[str, str]
    query: str | None
    extra_params: dict[str, str]
    text: str


def _wire(f: Filter, value: Any, log: Any) -> dict[str, str]:
    if f.name == "Account Credential Source":
        return parse_credential_source(value if value is not None else f.default)
    if f.name == "Account Probable Corporate Access Only":
        return {"probable_corporate_access": "1"} if _as_bool(value) else {}
    if f.name == "Breached DB Only With Password":
        return {"has_password": "1"} if _as_bool(value) else {}
    if f.name == "SPD Type":
        if not _key(value):
            return {}
        server, aliased = parse_spd_type(value)
        if aliased:
            log.info("SPD Type: the ciaops spelling Banking Account Number is sent as the server's {}".format(server))
        return {"type": server}  # raw through FeedWalk, never TIRequestParams (ciaops refuses two server types)
    if f.name == "Vulnerability Only With Exploit":
        return {"apply_has_exploit": "1"} if _as_bool(value if value is not None else f.default) else {}  # never 0
    if f.name == "Vulnerability Minimum CVSS":
        canonical = parse_min_cvss(value)
        return {"q": cvss_query(canonical)} if canonical is not None else {}
    raise ValueError("unknown connector filter {}".format(f.name))  # a code error, never operator input


def resolve_filters(collection: str, values: dict[str, Any], log: Any) -> AppliedFilters:
    """The filters this run sends, from the six parameter values keyed by ``Filter.name``. A foreign filter that is set
    gets one WARNING (fixed text: names only) and is neither validated nor sent; an applicable one is validated
    (``ValueError`` before any request)."""
    pairs: dict[str, str] = {}
    for f in FILTERS:
        value = values.get(f.name, f.default)
        if f.collection != collection:
            if _is_set(f, value):
                log.warn(FOREIGN_FILTER.format(f.name, f.collection, collection))
            continue
        pairs.update(_wire(f, value, log))
    allowed = COLLECTION_FILTERS.get(collection, frozenset())
    pairs = {k: v for k, v in sorted(pairs.items()) if k in allowed}  # the allow-list has the last word
    query = pairs.get("q")
    extra = {k: v for k, v in pairs.items() if k != "q"}
    return AppliedFilters(pairs, query, extra, "; ".join("{}={}".format(k, v) for k, v in pairs.items()))


def effective_hunting(collection: str, switch: Any) -> bool:
    """The hunting value actually sent - and fingerprinted, so the ignored switch never restarts the feed."""
    return True if collection in CONNECTOR_FORCED_SCOPE else bool(switch)


# -- the stored position ---------------------------------------------------------------------------------


def selection(collection: str, hunting: bool, pairs: dict[str, str]) -> dict[str, Any]:
    """What selects the feed, as stored beside the cursor (``ti_feed_selection``) for the comparison."""
    return {
        "collection": collection,
        "apply_hunting_rules": bool(hunting),
        "filters": {str(k): str(v) for k, v in sorted(pairs.items())},
    }


def selection_fingerprint(sel: dict[str, Any]) -> str:
    """The base fingerprint (collection + hunting) plus ``filters`` - sorted ``param=value`` pairs, canonical values -
    only when any filter is applied."""
    base: dict[str, Any] = {"collection": sel["collection"], "apply_hunting_rules": bool(sel["apply_hunting_rules"])}
    filters = sel.get("filters") or {}
    if filters:
        base["filters"] = sorted("{}={}".format(k, v) for k, v in filters.items())
    return feed_fingerprint(base)


def _cvss_of(q: Any) -> float | None:
    text = str(q or "")
    if not text.startswith("cvss_score:>="):
        return None
    try:
        return float(text.split(">=", 1)[1])
    except ValueError:
        return None


def is_narrowing(old: Any, new: Any) -> bool:
    """``new`` keeps every constraint of ``old`` (the same value, or a higher minimum CVSS) on the same collection and
    hunting view, possibly adding more. A removed filter, a lowered CVSS, a different SPD type or credential source, or
    a
    stored selection that cannot be read is not a narrowing."""
    try:
        if old["collection"] != new["collection"] or bool(old["apply_hunting_rules"]) != bool(
            new["apply_hunting_rules"]
        ):
            return False
        before, after = dict(old["filters"]), dict(new["filters"])
    except (KeyError, TypeError, ValueError):
        return False
    for key, value in before.items():
        if key not in after:
            return False
        if after[key] == value:
            continue
        if key == "q":
            was, now = _cvss_of(value), _cvss_of(after[key])
            if was is not None and now is not None and now >= was:
                continue
        return False
    return True


FILTERS_NARROWED = (
    "Connector filters narrowed ({} -> {}): resuming from the stored feed position (records the earlier filters "
    "delivered are not read again)"
)


def narrowed_line(stored: Any, stored_fingerprint: Any, new: dict[str, Any]) -> str | None:
    """The INFO line of a narrowed resume, or ``None`` (restart). The stored selection is trusted only when it hashes to
    the
    stored fingerprint - a failed write of either leaves them apart, and the run then restarts (duplicates, not loss).
    With no stored selection (a position stored before filters existed), a stored fingerprint equal to that of the empty
    selection on this collection and hunting view proves no filter was applied - it stands for that empty selection."""
    if stored is None:
        empty = selection(new["collection"], new["apply_hunting_rules"], {})
        if selection_fingerprint(empty) == stored_fingerprint:
            stored = empty
    try:
        trusted = isinstance(stored, dict) and selection_fingerprint(stored) == stored_fingerprint
    except (KeyError, TypeError, AttributeError):
        trusted = False
    if not trusted or not is_narrowing(stored, new):
        return None

    def text(sel: dict[str, Any]) -> str:
        return "; ".join("{}={}".format(k, v) for k, v in sorted(sel["filters"].items())) or "none"

    return FILTERS_NARROWED.format(text(stored), text(new))
