"""``Get TI Record by ID``.

One to ten TI records by collection and id, for the Search TI flow: Search TI's insight names record ids, a playbook
fetches the interesting ones here. Never part of the IoC chain (Summarize IoC does not read it).

The collection is one of the feeds Search TI can pull (``FEED_LIMITS``) minus the report feeds (Get Report) and
``compromised/breacheddb`` (Search Compromised Email). Two routes:

- ``GET <collection>/<id>`` - the bare record - on thirteen of them (the opt-in and global feeds);
- the hunting-scoped feed view ``<collection>/updated?q=id:<id>&limit=1`` (one page, an exact id match) on thirteen -
the
  seven default-scoped compromised / forum / git collections (by id ignored the hunting scope) and these six:
  ``osi/public_leak`` (by id answers the full, uncut text; the ~64 KiB view is used, never the full download),
  ``compromised/discord`` / ``compromised/messenger`` / ``malware/signature`` / ``malware/yara`` (by id answers 404 /
  400 / 204 for known ids) and ``attacks/ddos`` (by id served a record of the global view, outside the customer's
  hunting-rule scope - fail closed; sent with ``apply_hunting_rules=1``).

Scope: only the feed view is hunting-scoped. The by-id collections are the opt-in and global feeds,
whose default view is global by product design; every default-scoped collection is read through
the feed view.

"Not found" looks different on every by-id route: a 404 with any body (trusted after one ``user/granted_collections``
probe on the first, as Get Report does), a 204 with an empty body, and a ``suspicious_ip/*`` 400 whose message says the
IP is not found. ``attacks/phishing_group`` answers an unknown id with a 500 - that stays a per-id failure, never "not
found" (unknown is never not found). Per id: 401 / 403 / 429 / a timeout / TLS
end the run (what was found is kept); a 5xx, a dropped connection, an answer over a byte cap (only ``osi/public_leak``,
32 MiB, and ``utils/graph`` are capped - the other by-id answers are read whole) or of the wrong shape is that id's
note. Ids go into a URL path or a query: each is checked against its collection's form first and a refused
one is named by its position, never by its value. Records follow ``Mask sensitive data`` (a public leak's dump and
matches never masked), string caps and the ``data_note``; a per-record result-size guard omits the largest records
when the result would pass the platform's JSON limit. One case insight per run lists one line per id - a case-shaped
record's masked title line (cards as BIN + last 4 whatever the switch), any other record's fields named in
``RECORD_LINES`` with its network indicators defanged - never its body. No record value reaches a log line.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
import time
import traceback
from typing import Any
from urllib.parse import quote

from ciaops.exception import NotFoundException
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction

from .case_feeds import (
    CASE_COLLECTIONS,
    REPORT_COLLECTIONS,
    bound_lists,
    cap_record,
    cvss_label,
    get_path,
    record_summary,
)
from .config import Config
from .enrichment import (
    INSIGHT_HOSTS,
    RESULT_SIZE_SHARE,
    SEARCH_SLUGS,
    SUSPICIOUS_WORDS,
    _clock,
    _days,
    _distinct,
    _field_values,
    _insight_text,
    _listing,
    _safe_link,
    action_deadline,
)
from .errors import UnexpectedResponseError, classify, describe_shape, is_tls, server_said
from .feed import EXPLICITLY_SCOPED, FEED_LIMITS
from .links import insight_hosts
from .masking import MASK_DEFAULT, PARAM_MASK, maybe_mask, title_record
from .transport import ResponseTooLarge
from .utils_manager import GIBConnector

PARAM_COLLECTION = "Collection"
PARAM_RECORD_IDS = "Record IDs"
PARAM_INSIGHT = "Create insight"
MAX_IDS = 10  # more than 10 (after de-duplication) fail before any request
BREACHEDDB = "compromised/breacheddb"
# Every collection Search TI can pull, minus the report feeds and breacheddb.
ALLOWED: frozenset[str] = frozenset(set(FEED_LIMITS) - set(REPORT_COLLECTIONS) - {BREACHEDDB})
# The route table: fetched from one hunting-scoped feed page, never by id.
# `EXPLICITLY_SCOPED` (core/feed.py) - on attacks/ddos a plain `q=id:` is not hunting-scoped.
# By id ignored the hunting scope
# wherever it could be tested, and `q=id:<id>` is an exact single-record lookup (the group id on *_group) on the seven
# default-scoped collections below - so they leave the by-id route. 13 feed view, 13 by id;
# the by-id ones are the opt-in and global feeds.
FEED_VIEW: frozenset[str] = frozenset({
    "osi/public_leak",
    "compromised/discord",
    "compromised/messenger",
    "malware/signature",
    "malware/yara",
    "attacks/ddos",
    "compromised/access",
    "compromised/account_group",
    "compromised/bank_card_group",
    "compromised/masked_card",
    "compromised/spd",
    "darkweb/forums",
    "osi/git_repository",
})
PHISHING_GROUP = "attacks/phishing_group"
SUSPICIOUS_IP_PREFIX = "suspicious_ip/"
PACE_SECONDS = 1.0  # between requests (TI pacing, as the other by-id actions)

# Id forms per collection. A by-id id goes into a URL path (no slash, quote, space, colon - a colon also reads as
# field syntax), a feed-view id into `q=id:<id>` (letters, digits, `_`, `-` only).
_BY_ID_FORM = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_FEED_VIEW_FORM = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_FORMS: dict[str, tuple[re.Pattern, str]] = {
    "osi/public_leak": (re.compile(r"^[0-9a-fA-F]{40}$"), "40 hexadecimal characters"),
    # ASCII digits only - `\d` also matched Arabic-Indic and other Unicode digits.
    "compromised/discord": (re.compile(r"^[0-9]{1,20}$"), "decimal digits"),
    "malware/signature": (re.compile(r"^[0-9]{1,20}$"), "decimal digits"),
    "malware/yara": (re.compile(r"^[0-9]{1,20}$"), "decimal digits"),
    "compromised/messenger": (re.compile(r"^[0-9a-fA-F]{32}$"), "32 hexadecimal characters"),
}
_RESERVED = frozenset({"updated"})

# Result schema (a fixed key set).
ROW_KEYS = ("position", "id", "found", "record", "note")

REPORT_REFUSED = (
    "{} is a report collection: use Get Report for it (report dates, titles and PDFs). Nothing was requested."
)
BREACHEDDB_REFUSED = (
    "compromised/breacheddb is not fetched by id (its by-id route is unreliable and its ids are lists): use Search "
    "Compromised "
    "Email for it. Nothing was requested."
)
COLLECTION_REFUSED = (
    "{} must be one of the collections Search TI pulls (except the report feeds and "
    "compromised/breacheddb): {}. Nothing was requested."
)
NO_IDS = "Record IDs is required: one or more record ids, separated by commas or line breaks. Nothing was requested."
TOO_MANY_IDS = "Record IDs holds {} distinct ids: at most 10 record IDs per run. Nothing was requested."
REFUSED_ID_NOTE = "the record ID at position {} was refused before any request: not a valid id for {} ({})"
NOT_FOUND_NOTE = "no such record (HTTP 404)"
NOT_FOUND_204_NOTE = "no such record (HTTP 204, an empty answer)"
NOT_FOUND_IP_NOTE = "no such record (HTTP 400: the feed does not hold this IP)"
NOT_IN_FEED_VIEW = (
    "not found in the feed view (/updated?q=id: answered no record in this account's hunting-rule "
    "scope; the full by-id route is not used)"
)
# On the group collections `q=id:` matches the group record's id only - an events[] id
# answers 0 - so the note says which id to give.
# compromised/spd is left out - no evidence that its events carry ids.
GROUP_COLLECTIONS: frozenset[str] = frozenset({"compromised/account_group", "compromised/bank_card_group"})
NOT_IN_FEED_VIEW_GROUP = NOT_IN_FEED_VIEW + " - give the group id, not an events[] id"
AMBIGUOUS_NOTE = "ambiguous: the feed view answered {} records, none with the requested id"
ID_MISMATCH_NOTE = "the answered record's id differs from the requested id"
PHISHING_500_NOTE = (
    "the server answered HTTP 500; on attacks/phishing_group an unknown id also answers 500, so the record may not "
    "exist - "
    "check the id, re-run if it should"
)
SERVER_NOTE = "the server answered HTTP {} (after the SDK's retries); not read - re-run"
CONNECTION_NOTE = "did not answer (connection failed); not read - re-run"
TOO_LARGE_NOTE = "answered more than the {} MiB safety cap; not read"
BUDGET_NOTE = "not attempted: the time budget was spent - re-run with fewer ids"
OMITTED_NOTE = "record omitted: the result would exceed the platform's JSON size limit"
OMITTED_RUN_NOTE = "{} record(s) omitted, largest first: the result would exceed the platform's JSON size limit"
# A 404 on a collection's own feed is that collection, not the API URL (Search TI's wording).
FEED_VIEW_404 = "{} answered HTTP 404 (the collection is not available at this API): nothing more is requested from it."
UNEXPECTED_NOTE = "unexpected error ({})"
LOOKUP_404 = (
    "Group-IB API answered HTTP 404 for a lookup route: the API URL is wrong or a proxy strips its path. "
    "Check the API URL (it must end with /api/v2/)."
)
NOT_GRANTED = (
    "Group-IB API answered HTTP 404 for {collection} and {collection} is not among this account's granted entries "
    "(user/granted_collections): the collection is not granted to this account, or not exposed at this API URL - "
    "Ping's "
    "result lists the granted entries."
)
# Generic date keys for a collection without a case profile (the first one present is shown).
_DATE_KEYS = (
    "dateLastSeen",
    "dateFirstSeen",
    "updated",
    "created",
    "dateDetected",
    "date",
    "datetime",
    "lastSeen",
    "firstSeen",
    "updatedAt",
    "createdAt",
)


class _RunLevel(Exception):
    """A failure that ends the run; ``message`` is fit for run history."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def collection_param(raw: Any) -> str:
    """The ``Collection`` parameter, case-insensitive and trimmed, refused before any request."""
    text = str(raw or "").strip().lower()
    if text in REPORT_COLLECTIONS:
        raise ValueError(REPORT_REFUSED.format(text))
    if text == BREACHEDDB:
        raise ValueError(BREACHEDDB_REFUSED)
    if text not in ALLOWED:
        raise ValueError(COLLECTION_REFUSED.format(PARAM_COLLECTION, ", ".join(sorted(ALLOWED))))
    return text


def ids_param(raw: Any, collection: str | None = None) -> list[str]:
    """``Record IDs``: split on commas and line breaks, stripped, empties dropped, de-duplicated in order - on the
    form an accepted id is sent in (``ABC…``/``abc…``, ``::ffff:a.b.c.d``/``a.b.c.d`` are one id). More than
    ``MAX_IDS`` fails before any request. The values are never logged."""
    seen: list[str] = []
    keys: set[str] = set()
    for part in re.split(r"[,\r\n]+", str(raw or "")):
        token = part.strip()
        if not token:
            continue
        key = normalise_id(collection, token) if collection and id_refusal(collection, token) is None else token
        if key not in keys:
            keys.add(key)
            seen.append(token)
    if not seen:
        raise ValueError(NO_IDS)
    if len(seen) > MAX_IDS:
        raise ValueError(TOO_MANY_IDS.format(len(seen)))
    return seen


def id_refusal(collection: str, rid: str) -> str | None:
    """Why ``rid`` cannot be sent for ``collection`` (the form it must have), or ``None`` when it may."""
    if collection.startswith(SUSPICIOUS_IP_PREFIX):
        # The feeds hold IPv4. An IPv4-mapped IPv6 form is its IPv4 (`normalise_id`); any
        # other IPv6 or scoped form is refused - tor_node answers a malformed IP with 500 (~1 min of the SDK's retries).
        return None if _as_ipv4(rid) is not None else "an IPv4 address"
    if collection in _FORMS:
        pattern, form = _FORMS[collection]
        return None if pattern.match(rid) else form
    if collection in FEED_VIEW:
        return None if _FEED_VIEW_FORM.match(rid) else "letters, digits, '_' or '-', up to 128 characters"
    if not _BY_ID_FORM.match(rid) or set(rid) == {"."} or rid.lower() in _RESERVED:
        return "letters, digits, '.', '_' or '-', up to 128 characters, not a reserved route segment"
    return None


def _as_ipv4(rid: str) -> ipaddress.IPv4Address | None:
    try:
        address = ipaddress.ip_address(rid)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        return address.ipv4_mapped
    return address


_HEX_ID = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40})$")


def _same_id(answered: Any, rid: str) -> bool:
    """A 32/40-hex id matches case-insensitively on both sides; any other id exactly."""
    text = str(answered)
    return text.lower() == rid.lower() if _HEX_ID.match(text) and _HEX_ID.match(rid) else text == rid


def normalise_id(collection: str, rid: str) -> str:
    """The form an accepted id is sent and compared in: an IPv4 written canonically on ``suspicious_ip/*``, a
    32- or 40-hex id in lower case (an upper-case paste read "differs")."""
    if collection.startswith(SUSPICIOUS_IP_PREFIX):
        return str(_as_ipv4(rid))
    return rid.lower() if _HEX_ID.match(rid) else rid


def _granted(granted: Any, collection: str) -> bool:
    if not isinstance(granted, list):
        return False
    names = {SEARCH_SLUGS.get(g.get("collection"), g.get("collection")) for g in granted if isinstance(g, dict)}
    return collection in names


def _trust_404(poller: Any, collection: str, state: dict[str, bool]) -> None:
    """A 404 (or 204) is "no such record" only on a proven API URL and grant: the first one of the run is checked with
    one ``user/granted_collections`` probe (its own 404 propagates: the API URL), as Get Report does."""
    if state.get("proven"):
        return
    granted = poller.send_request(endpoint="user/granted_collections")
    if not _granted(granted, collection):
        raise _RunLevel(NOT_GRANTED.format(collection=collection))
    state["proven"] = True


def _feed_view_404(poller: Any, collection: str) -> str:
    """A 404 on the feed view is told apart with the grant probe ``_trust_404`` uses - the
    probe's own 404 is the API URL, a collection missing from the grant list is not granted, else the collection is not
    available at this API."""
    try:
        granted = poller.send_request(endpoint="user/granted_collections")
    except NotFoundException:
        return LOOKUP_404
    except Exception:  # noqa: BLE001 - the probe only words the message; the run already ends
        return FEED_VIEW_404.format(collection)
    return (
        FEED_VIEW_404.format(collection) if _granted(granted, collection) else NOT_GRANTED.format(collection=collection)
    )


def _fetch_by_id(
    poller: Any, collection: str, rid: str, state: dict[str, bool]
) -> tuple[dict[str, Any] | None, str | None]:
    """``GET <collection>/<id>``: (record, None), or (None, the note why there is none)."""
    try:
        content = poller.send_request(
            endpoint=f"{collection}/{quote(rid, safe='')}", ok_status_codes=(200, 204), decode=False
        )
    except NotFoundException:
        _trust_404(poller, collection, state)
        return None, NOT_FOUND_NOTE
    text = content.decode("utf-8", errors="replace") if isinstance(content, (bytes, bytearray)) else str(content or "")
    if not text.strip():
        _trust_404(poller, collection, state)
        return None, NOT_FOUND_204_NOTE
    try:
        body = json.loads(text)
    except ValueError:
        raise UnexpectedResponseError(f"{collection}/<id> answered a body that is not JSON") from None
    if (
        not isinstance(body, dict)
        or body.get("id") in (None, "", [], {})
        or isinstance(body.get("id"), (bool, dict, list))
    ):
        raise UnexpectedResponseError(
            f"{collection}/<id> answered {describe_shape(body)} instead of an object with an 'id'"
        )
    state["proven"] = True
    if not _same_id(body["id"], rid):
        return None, ID_MISMATCH_NOTE
    return body, None


def _fetch_feed_view(poller: Any, collection: str, rid: str) -> tuple[dict[str, Any] | None, str | None]:
    """One page of ``<collection>/updated?q=id:<id>&limit=1`` with the default hunting rules (never 0); only an item
    whose id equals the request counts."""
    params: dict[str, Any] = {"q": f"id:{rid}", "limit": 1}
    if collection in EXPLICITLY_SCOPED:
        params["apply_hunting_rules"] = 1  # a plain q= is not scoped there; never 0
    body = poller.send_request(endpoint=f"{collection}/updated", params=params)
    items = [item for item in (body.get("items") or []) if isinstance(item, dict)]
    exact = [item for item in items if _same_id(item.get("id"), rid)]
    if exact:
        return exact[0], None
    if not items:
        return None, NOT_IN_FEED_VIEW_GROUP if collection in GROUP_COLLECTIONS else NOT_IN_FEED_VIEW
    if len(items) >= 2:
        return None, AMBIGUOUS_NOTE.format(len(items))
    return None, ID_MISMATCH_NOTE


def _per_id_note(exc: BaseException, collection: str) -> str:
    """The note of a per-id failure, or ``_RunLevel`` for one that ends the run. Never the server's text."""
    if isinstance(exc, ResponseTooLarge):
        return TOO_LARGE_NOTE.format(getattr(exc, "cap_bytes", 0) // (1024 * 1024))
    if is_tls(exc):
        failure = classify(exc)
        raise _RunLevel(
            failure.action_message
            if failure is not None and failure.transport == "tls"
            else (
                "The TLS connection to the Group-IB API failed; check the API URL, the Verify SSL setting and any "
                "TLS-inspecting proxy."
            )
        )
    failure = classify(exc)
    if failure is None:
        # An error no class covers is that id's failure, named by its class only.
        return UNEXPECTED_NOTE.format(type(exc).__name__)
    status = failure.status
    if status in (401, 403):
        message = failure.action_message
        if status == 403:
            message += f" Or {collection} is not granted to this account - Ping's result lists the granted entries."
        raise _RunLevel(message)
    if status == 429 or failure.transport in ("timeout", "tls", "deadline"):
        raise _RunLevel(failure.action_message)
    if isinstance(failure, UnexpectedResponseError):
        return str(failure)
    if status is not None and status >= 500:
        return PHISHING_500_NOTE if collection == PHISHING_GROUP else SERVER_NOTE.format(status)
    if failure.transport in ("connect", "retries"):
        return CONNECTION_NOTE
    if status == 400:
        return "the server answered HTTP 400 (it could not parse the request); not read"
    raise _RunLevel(failure.action_message)


# -- what the insight line of a record may show
# -------------------------------------------------------------------------
#
# The collections without a case title: a fixed list of fields per collection - (label, path, how). A path's dots
# descend into objects, `[]` spreads a list, `|` separates alternatives (a field that is an object on one feed and a
# list on another). Only listed fields are shown: never a rule body, a proof of concept, a description or any other
# free text of the record. A field that is empty, missing or of another type is left out.
#
#   ioc / iocs  a network indicator, defanged (one / up to three)        "<label> <value>"
#   names       distinct short strings                                   "<label>: a, b"
#   text        one short string or number                               "<label>: <value>" (no label: the value alone)
#   plain       one short string or number                               "<label> <value>"
#   day         an ISO date                                              "<label> <YYYY-MM-DD>"
#   max         the highest whole number                                 "<label> <n>"
#   count       the number of list items                                 "<label> <n>"
#   words       fixed words, always shown
#   kind        the record's own type word                               "<value> <label>"
_FIRST_LAST = (("first seen", "dateFirstSeen", "day"), ("last seen", "dateLastSeen", "day"))


def _suspicious(slug: str, *extra: tuple[str, str, str]) -> tuple[tuple[str, str, str], ...]:
    return (
        (SUSPICIOUS_WORDS[slug], "", "words"),
        ("IP", "ipv4.ip", "ioc"),
        ("country", "ipv4.countryCode", "names"),
        *extra,
        *_FIRST_LAST,
    )


RECORD_LINES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "malware/cnc": (
        ("C2", "cnc", "ioc"),
        ("malware", "malwareList[].name", "names"),
        ("threat actor", "threatActor[].name|threatActor.name", "names"),
        ("resolves to", "ipv4[].ip", "iocs"),
        ("ASN", "ipv4[].asn", "names"),
        ("provider", "ipv4[].provider", "names"),
        ("country", "ipv4[].countryCode", "names"),
        ("platform", "platform", "text"),
        *_FIRST_LAST,
    ),
    "ioc/primary": (
        ("indicator", "type", "kind"),
        ("IP", "ip[].ip", "iocs"),
        ("domain", "domain[].domain", "iocs"),
        ("URL", "url[].url", "iocs"),
        ("SHA-256", "hash.sha256", "plain"),
        ("risk score", "riskScore|ip[].riskScore|domain[].riskScore|url[].riskScore", "max"),
        ("malware", "malwareList[].name", "names"),
        ("threat actor", "threatActorList[].name", "names"),
        ("threat", "threatList[].name", "names"),
        ("source", "source", "text"),
        *_FIRST_LAST,
    ),
    "suspicious_ip/scanner": _suspicious("suspicious_ip/scanner", ("categories", "categories[]", "names")),
    "suspicious_ip/tor_node": _suspicious("suspicious_ip/tor_node"),
    "suspicious_ip/open_proxy": _suspicious(
        "suspicious_ip/open_proxy", ("port", "port", "plain"), ("type", "type", "text")
    ),
    "suspicious_ip/socks_proxy": _suspicious("suspicious_ip/socks_proxy"),
    "suspicious_ip/vpn": _suspicious("suspicious_ip/vpn", ("VPN", "names[]", "names")),
    "attacks/phishing_group": (
        # `status` is an integer the API gives no legend for: not shown.
        ("phishing domain", "domain", "ioc"),
        ("brand", "brand", "text"),
        ("objective", "objective[]|objective", "names"),
        ("phishing pages", "countPhishing", "plain"),
        ("detected", "date.detected", "day"),
    ),
    "attacks/ddos": (
        ("DDoS target", "target.ipv4.ip|target.domain", "ioc"),
        ("port", "target.port", "plain"),
        ("protocol", "protocol", "text"),
        ("type", "type", "text"),
        ("began", "dateBegin", "day"),
        ("ended", "dateEnd", "day"),
    ),
    "attacks/deface": (
        ("defaced", "url", "ioc"),
        ("domain", "targetDomain", "ioc"),
        ("threat actor", "threatActor.name|threatActor[].name", "names"),
        ("date", "date", "day"),
    ),
    "attacks/phishing_kit": (("phishing kit", "hash", "plain"), *_FIRST_LAST),
    "malware/config": (
        ("malware configuration", "", "words"),
        ("malware", "malware.name|malware[].name", "names"),
        ("sample", "file[].sha256|file[].sha1", "plain"),
        *_FIRST_LAST,
    ),
    "malware/signature": (
        ("Suricata rule", "name", "plain"),
        ("SID", "sid", "plain"),
        ("class", "class", "text"),
        ("severity", "severity", "plain"),
        ("malware", "malware[].name", "names"),
        ("created", "createdAt", "day"),
    ),
    "malware/yara": (
        ("YARA rule", "name", "plain"),
        ("source", "sourceName", "text"),
        ("malware", "malware[].name", "names"),
        ("created", "createdAt", "day"),
    ),
    # The post's `title` is often its id and its text is free text: neither is shown.
    "hi/open_threats": (
        ("open-source post", "", "words"),
        ("source", "source", "text"),
        ("type", "sourceType", "text"),
        ("threat actor", "threatActors[].name", "names"),
        ("posted", "createdAt", "day"),
        ("detected", "dateDetected", "day"),
        ("IPs", "data.ip[]", "count"),
        ("domains", "data.domains[]", "count"),
        ("hashes", "data.hashes[]", "count"),
        ("CVE", "data.cve[].id", "names"),
    ),
    "osi/vulnerability": (
        ("", "mergedCvss", "cvss"),
        ("", "title", "text"),
        ("", "hasExploit", "exploit"),
        ("published", "datePublished|published", "day"),
    ),
}
LINE_IOCS = 3  # indicators of one field, then "and K more"
LINE_CAP = 500  # characters of one record's line, the cut marked with an ellipsis
CONTENT_CAP = 6000  # characters of the whole case insight (ten lines at the cap fit)


def defang(value: Any) -> str:
    """A network indicator that cannot be clicked: ``hxxp`` for the scheme, ``[.]`` for the dots of the host (every dot
    of a bare domain or address). The exact value stays in the result JSON."""
    text = _insight_text(value)
    scheme, separator, rest = text.partition("://")
    if not separator:
        scheme, rest = "", text
    prefix = f"{scheme.lower().replace('http', 'hxxp')}://" if separator else ""
    if not separator and rest.startswith("//"):  # a protocol-relative value: the host follows the slashes
        prefix, rest = "//", rest[2:]
    host, slash, tail = rest.partition("/")
    host = host.rpartition("@")[2]  # credentials in an indicator are not shown, with or without a scheme
    return f"{prefix}{host.replace('.', '[.]')}{slash}{tail}"


def _path_values(record: Any, path: str) -> list[Any]:
    return [value for alternative in path.split("|") for value in _field_values(record, alternative)]


def _line_part(record: dict[str, Any], label: str, path: str, how: str) -> str:
    if how == "words":
        return label
    values = _path_values(record, path)
    if how == "count":
        return f"{label} {len(values)}" if values else ""
    if how == "cvss":
        return cvss_label(values[0] if values else None)
    if how == "exploit":
        if not values or not isinstance(values[0], bool):
            return ""
        count = record.get("exploitCount")
        counted = f" ({count})" if isinstance(count, int) and not isinstance(count, bool) and count > 0 else ""
        return f"exploit available{counted}" if values[0] else "no known exploit"
    if how == "day":
        days = _days(values)
        return f"{label} {days[0]}" if days else ""
    if how == "max":
        numbers = [v for v in values if isinstance(v, int) and not isinstance(v, bool)]
        return f"{label} {max(numbers)}" if numbers else ""
    if how in ("ioc", "iocs"):
        shown = list(dict.fromkeys(text for text in (defang(v) for v in values if isinstance(v, str)) if text))
        if not shown:
            return ""
        return f"{label} {shown[0]}" if how == "ioc" else f"{label} {_listing(shown, LINE_IOCS)}"
    texts = _distinct(values)
    if not texts:
        return ""
    if how == "names":
        return f"{label}: {_listing(texts, 3)}"
    if how == "kind":
        return f"{texts[0]} {label}"
    if how == "plain":
        return f"{label} {texts[0]}"
    return f"{label}: {texts[0]}" if label else texts[0]  # text


def _evaluation_parts(record: dict[str, Any]) -> list[str]:
    """The record's own TLP and severity, where the feed carries them - never a made-up one."""
    parts = []
    tlp = _distinct(_path_values(record, "evaluation.tlp|evaluation.TLP"))
    if tlp:
        word = tlp[0].upper()
        parts.append(word if word.startswith("TLP:") else f"TLP:{word}")
    severity = _distinct(_path_values(record, "evaluation.severity"))
    if severity:
        parts.append(f"severity {severity[0]}")
    return parts


def _summary_line(collection: str, raw: dict[str, Any], hosts: frozenset[str] = INSIGHT_HOSTS) -> str:
    """What the record is, in one line. A case-shaped collection: its title line from the masked projection (cards as
    BIN + last 4 whatever the switch) and its first date. Any other: the fields ``RECORD_LINES`` names for it, its TLP
    and
    severity when it carries them, and a portal link on the portal's own host. Never the body."""
    safe = title_record(copy.deepcopy(raw), collection)
    profile = CASE_COLLECTIONS.get(collection)
    parts: list[str] = []
    if profile is None and collection in RECORD_LINES:
        built = [(how, _line_part(safe, label, path, how)) for label, path, how in RECORD_LINES[collection]]
        parts = [part for _, part in built if part]
        if not [part for how, part in built if part and how != "words" and part != "no CVSS"]:
            return ""  # nothing of the record itself: the caller says "found"
        parts.extend(_evaluation_parts(safe))
        link = _safe_link(safe.get("portalLink"), hosts)
        if link:
            parts.append(f"Portal: {link}")
        line = " - ".join(parts)
        return line
    if profile is not None:
        summary = record_summary(profile, safe)
        if summary:
            parts.append(summary)
        paths = profile.time_paths
    else:
        paths = _DATE_KEYS
    for path in paths:
        value = get_path(safe, path)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and value not in ("", 0):
            parts.append(str(value))
            break
    return " - ".join(parts)


# Notes of an id the server answered (read): not found, ambiguous (prefix-checked), another id. Anything else unread.
_READ_NOTES = frozenset({
    NOT_FOUND_NOTE,
    NOT_FOUND_204_NOTE,
    NOT_FOUND_IP_NOTE,
    NOT_IN_FEED_VIEW,
    NOT_IN_FEED_VIEW_GROUP,
    ID_MISMATCH_NOTE,
    OMITTED_NOTE,
})


def _retryable(note: Any) -> bool:
    """Whether a row's note is a server or connection error, the kind a re-run can get past."""
    text = str(note or "")
    return text == CONNECTION_NOTE or (text.startswith("the server answered HTTP 5") and text.endswith("re-run"))


def _sdk_size(part: Any) -> int:
    # The SDK stores each JSON as a string and measures json.dumps of the whole (see enrichment.trim_if_oversized).
    return len(json.dumps(json.dumps(part)))


def _guard_size(siemplify: Any, out: dict[str, Any]) -> None:
    """The largest records are omitted (row kept, ``record: null`` with a note) until the result fits."""
    cap_mb = getattr(siemplify, "max_json_result_size", 15) or 15
    budget = cap_mb * 1_048_576 * RESULT_SIZE_SHARE
    if _sdk_size(out) <= budget:
        return
    ranked = sorted(
        (row for row in out["records"] if row["record"] is not None),
        key=lambda row: _sdk_size(row["record"]),
        reverse=True,
    )
    omitted = 0
    for row in ranked:
        row["record"] = None
        row["note"] = OMITTED_NOTE
        omitted += 1
        if _sdk_size(out) + _sdk_size(OMITTED_RUN_NOTE.format(omitted)) <= budget:
            break
    out["notes"].append(OMITTED_RUN_NOTE.format(omitted))
    siemplify.LOGGER.warn(
        "Get TI Record by ID: {} record(s) omitted from the result (the platform's JSON size limit)".format(omitted)
    )


def run_get_ti_record() -> None:
    """Body of ``Get TI Record by ID``: parameters, one request per id, the records, one case insight, the result."""

    siemplify = SiemplifyAction()
    siemplify.script_name = Config.GC_GET_TI_RECORD_SCRIPT_NAME
    out: dict[str, Any] = {"collection": None, "requested": [], "found": 0, "records": [], "notes": []}

    def finish(message: str, result_value: bool, status: str) -> None:
        siemplify.result.add_result_json(out)
        siemplify.end(message, result_value=result_value, execution_state=status)

    try:
        collection = collection_param(siemplify.extract_action_param(param_name=PARAM_COLLECTION, print_value=True))
        # print_value=False: a mistyped id may be something pasted by mistake - never logged.
        ids = ids_param(siemplify.extract_action_param(param_name=PARAM_RECORD_IDS, print_value=False), collection)
        mask = siemplify.extract_action_param(
            param_name=PARAM_MASK, default_value=MASK_DEFAULT, input_type=bool, print_value=False
        )
        create_insight = siemplify.extract_action_param(
            param_name=PARAM_INSIGHT, default_value=True, input_type=bool, print_value=True
        )
        siemplify.LOGGER.info("{}: {}".format(PARAM_MASK, "on" if mask else "off"))
        out["collection"] = collection
        connector = GIBConnector(siemplify)
        poller = connector.init_action_poller()
    except Exception as exc:  # noqa: BLE001 - set-up only: parameters and credentials, no API call
        siemplify.LOGGER.error("{}\n{}".format(exc, traceback.format_exc()))
        finish(str(exc), False, EXECUTION_STATE_FAILED)
        return

    route = "feed view" if collection in FEED_VIEW else "by id"
    siemplify.LOGGER.info("Get TI Record by ID: {}, {} id(s), {}".format(collection, len(ids), route))
    deadline = action_deadline(siemplify)
    state = {"proven": False}
    raws: dict[int, dict[str, Any]] = {}
    failure_message: str | None = None
    attempted = 0
    for position, rid in enumerate(ids, start=1):
        row: dict[str, Any] = {"position": position, "id": None, "found": False, "record": None, "note": None}
        out["records"].append(row)
        refusal = id_refusal(collection, rid)
        if refusal:
            row["note"] = REFUSED_ID_NOTE.format(position, collection, refusal)
            out["requested"].append(None)
            siemplify.LOGGER.info("Get TI Record by ID: id {} refused before any request".format(position))
            continue
        rid = normalise_id(collection, rid)
        row["id"] = rid
        out["requested"].append(rid)
        if failure_message is not None:
            row["note"] = "not requested: the run ended at an earlier id"
            continue
        if attempted and deadline is not None and _clock() >= deadline:
            row["note"] = BUDGET_NOTE
            continue
        if attempted:
            time.sleep(PACE_SECONDS)
        attempted += 1
        try:
            if collection in FEED_VIEW:
                record, note = _fetch_feed_view(poller, collection, rid)
            else:
                record, note = _fetch_by_id(poller, collection, rid, state)
        except _RunLevel as stop:
            failure_message = stop.message
            row["note"] = "not read: the run ended here"
            continue
        except NotFoundException:
            failure_message = _feed_view_404(poller, collection) if collection in FEED_VIEW else LOOKUP_404
            row["note"] = "not read: the run ended here"
            continue
        except Exception as exc:  # noqa: BLE001 - classified: per id or run-level
            if collection.startswith(SUSPICIOUS_IP_PREFIX):
                failure = classify(exc)
                if failure is not None and failure.status == 400 and server_said(exc, "not found"):
                    row["note"] = NOT_FOUND_IP_NOTE
                    siemplify.LOGGER.info("Get TI Record by ID: id {} - not found (HTTP 400)".format(position))
                    continue
            try:
                row["note"] = _per_id_note(exc, collection)
            except _RunLevel as stop:
                failure_message = stop.message
                row["note"] = "not read: the run ended here"
            siemplify.LOGGER.warn("Get TI Record by ID: id {} - {}".format(position, type(exc).__name__))
            continue
        if record is None:
            row["note"] = note
            siemplify.LOGGER.info("Get TI Record by ID: id {} - not found".format(position))
            continue
        try:
            row["record"] = cap_record(bound_lists(maybe_mask(copy.deepcopy(record), collection, mask)), collection)
        except Exception as exc:  # noqa: BLE001 - masking / capping failed on this record: its failure, never the run's
            row["note"] = UNEXPECTED_NOTE.format(type(exc).__name__)
            siemplify.LOGGER.warn("Get TI Record by ID: id {} - {}".format(position, type(exc).__name__))
            continue
        row["found"] = True
        raws[position] = record
        siemplify.LOGGER.info("Get TI Record by ID: id {} - found, {} top-level keys".format(position, len(record)))

    found = sum(1 for row in out["records"] if row["found"])
    out["found"] = found
    _guard_size(siemplify, out)

    if create_insight and out["records"]:
        lines = []
        # A portal link is shown only on the portal's host or the API URL's own.
        hosts = insight_hosts(connector.api_url)
        for row in out["records"]:
            label = row["id"] if row["id"] is not None else f"position {row['position']}"
            if row["found"]:
                try:
                    summary = _summary_line(collection, raws[row["position"]], hosts)
                except Exception as exc:  # noqa: BLE001 - the insight line of one record never ends the run
                    summary = ""
                    siemplify.LOGGER.warn(
                        "Get TI Record by ID: id {} - insight line not built ({})".format(
                            row["position"], type(exc).__name__
                        )
                    )
                line = f"{label}: {summary}" if summary else f"{label}: found"
                lines.append(line if len(line) <= LINE_CAP else line[: LINE_CAP - 1].rstrip() + "…")
            elif row["id"] is None:
                lines.append(f"{label}: refused (not a valid id for {collection})")
            else:
                lines.append(
                    f"{label}: not found ({row['note']})"
                    if row["note"]
                    in (NOT_FOUND_NOTE, NOT_FOUND_204_NOTE, NOT_FOUND_IP_NOTE, NOT_IN_FEED_VIEW, NOT_IN_FEED_VIEW_GROUP)
                    else f"{label}: not read ({row['note']})"
                )
        siemplify.create_case_insight(
            triggered_by=Config.PROVIDER_NAME,
            title=f"Group-IB TI {collection}: {found} of {len(out['records'])} record(s)",
            content="\n".join(lines)[:CONTENT_CAP],
            entity_identifier="",
            severity=0,
            insight_type=0,
        )

    total = len(out["records"])
    refused = sum(1 for row in out["records"] if row["id"] is None)
    summary = f"Found {found} of {total} record(s) in {collection}."
    if refused:
        summary += f" {refused} record ID(s) refused before any request (see the result)."
    # An id that was not read is not "not found" - the count tells a playbook which it is.
    not_read = sum(
        1
        for row in out["records"]
        if row["id"] is not None
        and not row["found"]
        and row["note"] not in _READ_NOTES
        and row["note"] != BUDGET_NOTE
        and not str(row["note"]).startswith("ambiguous")
    )
    if not_read:
        summary += f" {not_read} not read (see the result)."
    if failure_message is not None:
        siemplify.LOGGER.error(failure_message)
        finish(failure_message + (f" {summary}" if found else ""), found > 0, EXECUTION_STATE_FAILED)
        return
    # "Not read" is not "not found". When no id that was asked got an answer and a server or connection error is
    # among the reasons, the run established nothing and a re-run may: it fails. A failure that would repeat (an
    # id the server cannot parse, an answer over the size cap) stays that id's note in a completed run.
    answered = sum(
        1 for row in out["records"] if row["id"] is not None and (row["found"] or row["note"] in _READ_NOTES)
    )
    retryable = sum(1 for row in out["records"] if _retryable(row["note"]))
    budget_left = sum(1 for row in out["records"] if row["note"] == BUDGET_NOTE)
    if retryable and not answered:
        message = (
            f"No record could be read from {collection}: {retryable} record ID(s) got a server or connection error "
            "(see the result). Run the action again."
        )
        if refused:
            message += f" {refused} record ID(s) refused before any request."
        if budget_left:
            message += f" {budget_left} not attempted: the time budget was spent."
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    if budget_left:
        summary += f" {budget_left} not attempted: the time budget was spent - re-run for them."
    finish(summary, found > 0, EXECUTION_STATE_COMPLETED)
