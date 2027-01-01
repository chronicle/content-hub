"""The case-shaped collections the TI Collection Connector polls, and how a record becomes a case.

Scope: records about the customer's own assets and
people - low volume, PII-heavy, each one worth an analyst's attention. IoC feeds are not here; they
are served by the SIEM half.

Per collection this module knows where the record id lives (``compromised/breacheddb`` wraps it in a
list), which date is the event time, which safe fields make a readable case title, and whether the
feed carries an ``evaluation`` block at all (the chat feeds and ``darkweb/forums`` do not).

The connector also polls ``osi/vulnerability`` (hunting-rule view only). It is
not case-shaped - no customer data, and the actions' case list stays the eleven - so the connector's list
(``CONNECTOR_COLLECTIONS``) and the actions' list (``CASE_COLLECTIONS``) are kept apart.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

# SOAR case priorities (SiemplifyConnectorsDataModel.CaseInfo.priority).
PRIORITY_BY_NAME: dict[str, int] = {
    "Informative": -1,
    "Low": 40,
    "Medium": 60,
    "High": 80,
    "Critical": 100,
}

# Group-IB `evaluation.severity` -> SOAR priority. `gray` is the file-level "no verdict" on
# osi/git_repository; a missing block falls back to the connector's default (see priority_for).
SEVERITY_TO_PRIORITY: dict[str, int] = {
    "red": PRIORITY_BY_NAME["Critical"],
    "orange": PRIORITY_BY_NAME["High"],
    "yellow": PRIORITY_BY_NAME["Medium"],
    "green": PRIORITY_BY_NAME["Low"],
    "gray": PRIORITY_BY_NAME["Informative"],
}


@dataclass(frozen=True, slots=True)
class CollectionProfile:
    collection: str
    label: str
    id_path: str
    time_paths: tuple[str, ...]  # first one present wins
    summary_paths: tuple[str, ...]  # joined with " / " into the case title
    has_evaluation: bool = True
    # Documented top-level keys. A record with other keys is
    # not an error - new keys are logged as schema drift so an API change is noticed early.
    expected_keys: frozenset[str] = frozenset()
    # Keys present on part of the records only - neither "new" when present nor "missing" when absent.
    optional_keys: frozenset[str] = frozenset()
    # False for a collection the connector polls that is not the customer's own data (osi/vulnerability);
    # such a profile is in CONNECTOR_COLLECTIONS only, never in the actions' CASE_COLLECTIONS.
    case_shaped: bool = True
    # The run's `filters_applied` text. The connector sets it per run (`dataclasses.replace`) so the
    # event is built - and capped - with it; empty in the static profiles above.
    filters_applied: str = ""


CONNECTOR_COLLECTIONS: dict[str, CollectionProfile] = {
    p.collection: p
    for p in (
        CollectionProfile(
            "compromised/account_group",
            "Compromised account",
            "id",
            ("dateLastSeen", "dateFirstSeen"),
            ("service.domain", "login"),
            expected_keys=frozenset({
                "id",
                "login",
                "password",
                "dateFirstSeen",
                "dateLastSeen",
                "dateFirstCompromised",
                "dateLastCompromised",
                "port",
                "parsedLogin",
                "service",
                "events",
                "eventCount",
                "evaluation",
                "displayOptions",
                "malware",
                "threatActor",
                "source",
                "sourceType",
                "sourceId",
                "seqUpdate",
                "portalLink",
            }),
        ),
        CollectionProfile(
            "compromised/bank_card_group",
            "Compromised bank card",
            "id",
            ("dateLastCompromised", "dateLastSeen", "dateFirstSeen"),
            ("cardInfo.number", "cardInfo.issuer.issuer"),
            expected_keys=frozenset({
                "id",
                "seqUpdate",
                "cardInfo",
                "eventCount",
                "events",
                "dateFirstSeen",
                "dateLastSeen",
                "dateFirstCompromised",
                "dateLastCompromised",
                "evaluation",
                "isMasked",
                "silentInsert",
                "malware",
                "threatActor",
                "source",
                "sourceId",
                "sourceType",
                "stixGuid",
                "baseName",
                "serviceCode",
                "displayOptions",
            }),
        ),
        CollectionProfile(
            "compromised/masked_card",
            "Compromised masked card",
            "id",
            ("dateDetected", "dateCompromised"),
            ("cardInfo.number", "cardInfo.issuer.issuer"),
            expected_keys=frozenset({
                "id",
                "seqUpdate",
                "baseName",
                "cardInfo",
                "cnc",
                "sourceLink",
                "sourceType",
                "dateCompromised",
                "dateDetected",
                "owner",
                "malware",
                "threatActor",
                "price",
                "isDump",
                "isExpired",
                "isMasked",
                "track",
                "client",
                "evaluation",
                "displayOptions",
            }),
        ),
        CollectionProfile(
            "compromised/access",
            "Access for sale",
            "id",
            ("dateDetected", "dateCompromised"),
            ("target.host", "malware.name"),
            expected_keys=frozenset({
                "id",
                "type",
                "accessType",
                "cms",
                "dateCompromised",
                "dateDetected",
                "description",
                "industries",
                "price",
                "seqUpdate",
                "techSeqUpdate",
                "sourceDbId",
                "sourceLink",
                "malware",
                "cnc",
                "target",
                "sourceInfo",
                "rawData",
                "rawDataHighlighted",
                "evaluation",
                "displayOptions",
            }),
        ),
        CollectionProfile(
            "compromised/breacheddb",
            "Breached database record",
            "id[0]",
            ("uploadTime", "updateTime", "leakPublished"),
            ("leakName", "email[0]"),
            expected_keys=frozenset({
                "id",
                "leakName",
                "description",
                "leakPublished",
                "authors",
                "email",
                "password",
                "addInfo",
                "downloadLinkList",
                "reaperMessageId",
                "evaluation",
                "uploadTime",
                "updateTime",
            }),
        ),
        CollectionProfile(
            "compromised/spd",
            "Suspicious payment details",
            "id",
            ("lastSeenAt", "createdAt"),
            ("type", "value.value"),
            expected_keys=frozenset({
                "id",
                "type",
                "serviceType",
                "services",
                "value",
                "ownerName",
                "ownerNames",
                "country",
                "illegalScore",
                "tags",
                "sources",
                "events",
                "malware",
                "threatActor",
                "evaluation",
                "createdAt",
                "firstSeenAt",
                "lastSeenAt",
                "displayOptions",
                "seqUpdate",
            }),
        ),
        CollectionProfile(
            "compromised/messenger",
            "Telegram message",
            "id",
            ("messageTs",),
            ("chatStat.title", "name"),
            has_evaluation=False,
            expected_keys=frozenset({
                "id",
                "seqUpdate",
                "messageId",
                "messageTs",
                "lastEditTs",
                "name",
                "message",
                "translatedMessage",
                "author",
                "chatStat",
                "media",
                "edits",
                "repliedMessage",
                "isReply",
                "deleted",
                "highlight",
                "selected",
            }),
        ),
        CollectionProfile(
            "compromised/discord",
            "Discord message",
            "id",
            ("ts",),
            ("channel.server", "channel.name"),
            has_evaluation=False,
            expected_keys=frozenset({
                "id",
                "text",
                "translation",
                "ts",
                "repliedMessage",
                "highlight",
                "edits",
                "deleted",
                "media",
                "rules",
                "channel",
                "author",
                "seqUpdate",
            }),
        ),
        CollectionProfile(
            "darkweb/forums",
            "Dark web forum post",
            "id",
            ("datetime", "uploadTime"),
            ("forum", "topic"),
            has_evaluation=False,  # the key is present, its value null
            expected_keys=frozenset({
                "id",
                "message",
                "clear_message",
                "message_hash",
                "message_len",
                "lang",
                "message_lang",
                "topic",
                "topicHash",
                "topic_info",
                "thread_id",
                "first_post",
                "last_post",
                "forum",
                "forum_path_tree",
                "domain",
                "url",
                "nickname",
                "nicknameUrl",
                "categories",
                "datetime",
                "uploadTime",
                "updateDatetimeAlert",
                "isFavorite",
                "isHidden",
                "ocr_analyser",
                "evaluation",
                "seqUpdate",
            }),
        ),
        CollectionProfile(
            "osi/public_leak",
            "Public leak",
            "id",
            ("updated", "created"),
            ("linkList[0].source", "linkList[0].title"),
            expected_keys=frozenset({
                "id",
                "hash",
                "seqUpdate",
                "created",
                "updated",
                "language",
                "size",
                "type",
                "data",
                "displayOptions",
                "evaluation",
                "bind",
                "linkList",
                "matches",
                "dataTruncated",
            }),  # dataTruncated: the server cuts `data` at 64 KB
        ),
        CollectionProfile(
            "osi/git_repository",
            "Git repository leak",
            "id",
            ("dateDetected", "dateUpdated", "dateCreated"),
            ("name",),
            expected_keys=frozenset({
                "id",
                "name",
                "source",
                "dateCreated",
                "dateDetected",
                "dateUpdated",
                "seqUpdate",
                "evaluation",
                "dataFound",
                "matchesType",
                "rules",
                "relations",
                "numberOf",
                "contributors",
                "files",
                "companyId",
                "foundValues",
                "company",
                "favouriteForCompanies",
                "hideForCompanies",
                "isFavourite",
                "isHidden",
            }),
        ),
        # The hunting-rule view of the advisories feed. The id is not always a CVE (scanner plugin
        # ids exist); the title is `id / CVSS n / title` - never a PoC body. `evaluation` is absent on the no-CVSS
        # minority
        # (default priority then). Keys: the 40 every record carries;
        # `cvss`, `extCvss`, `evaluation` arrive together, on the scored records only.
        CollectionProfile(
            "osi/vulnerability",
            "Vulnerability",
            "id",
            ("dateLastSeen", "dateModified", "datePublished"),
            ("id", "mergedCvss", "title"),
            expected_keys=frozenset({
                "affectedSoftware",
                "bulletinFamily",
                "cpe",
                "cpeTable",
                "cveList",
                "cveListEpss",
                "cvssAttackVector",
                "darkweb",
                "dateLastSeen",
                "dateModified",
                "datePublished",
                "description",
                "displayOptions",
                "epss",
                "exploitCount",
                "exploitList",
                "exploitation",
                "extDescription",
                "githubLinkList",
                "hasExploit",
                "href",
                "id",
                "lastseen",
                "mergedCvss",
                "mergedCvssVector",
                "modified",
                "portalLink",
                "provider",
                "published",
                "references",
                "reporter",
                "seenInTheWild",
                "seqUpdate",
                "softwareMixed",
                "threats",
                "threatsList",
                "timeLineData",
                "title",
                "twitter",
                "type",
            }),
            optional_keys=frozenset({"cvss", "extCvss", "evaluation"}),
            case_shaped=False,
        ),
    )
}

# The actions' case list (Search Compromised Email's pulls and `Collections`, Get TI Record by ID's insight line, the
# masking
# text sweep): today's eleven, osi/vulnerability excluded.
CASE_COLLECTIONS: dict[str, CollectionProfile] = {c: p for c, p in CONNECTOR_COLLECTIONS.items() if p.case_shaped}

SUMMARY_MAX_CHARS = 120
# Lists inside a returned record longer than this are cut (a marker says how many were dropped):
# osi/vulnerability cpeTable[] alone can hold thousands of entries per record, a WHOIS history hundreds.
LIST_BOUND = 100


def bound_lists(value: Any, limit: int = LIST_BOUND) -> Any:
    """Cut every list longer than ``limit`` (recursively), leaving a marker with the count dropped."""
    if isinstance(value, dict):
        return {k: bound_lists(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        head = [bound_lists(v, limit) for v in value[:limit]]
        return head + [f"[{len(value) - limit} more items omitted]"] if len(value) > limit else head
    return value


# Size caps - not masking: the start of a value is kept and the marker says how much was cut. Unmasked,
# leak, git and forum bodies are large: a forum post body can run to hundreds of thousands of characters,
# carried twice (`message`, `clear_message`). 65,536 characters lets
# osi/public_leak `data` (server-capped at that length) through whole.
STRING_CAP = 65_536
EVENT_CAP_BYTES = 262_144


def _cut(text: str, keep: int) -> str:
    return text[:keep] + " [omitted {} chars]".format(len(text) - keep)


def cap_strings(value: Any, limit: int = STRING_CAP) -> Any:
    """Copy ``value`` with every string longer than ``limit`` cut to ``limit`` and marked (recursively)."""
    if isinstance(value, dict):
        return {k: cap_strings(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [cap_strings(v, limit) for v in value]
    if isinstance(value, str) and len(value) > limit:
        return _cut(value, limit)
    return value


# The report feeds (Get Report's routes): their bodies are never string-capped in any action: a
# report description can run past 65,536 characters, and earlier versions delivered them
# whole. The result-size guards of the actions remain their bound.
REPORT_COLLECTIONS = (
    "apt/threat",
    "hi/threat",
    "apt/threat_actor",
    "hi/threat_actor",
    "malware/malware",
    "hi/analytic",
)


PUBLIC_LEAK_NOTE = "data holds the first 64 KiB of a {} text, cut by Group-IB; the full text is available by record id"


def public_leak_note(collection: str, record: dict[str, Any]) -> str | None:
    """The feed carries the first 64 KiB of a leak's text; ``dataTruncated`` (boolean
    true only) marks the cut and ``size`` is the whole text's size in bytes - its UTF-8 length on every by-id record
    checked, the character count on a
    few feed records, so the note's MB figure is approximate. Fixed words and a size,
    never a record value."""
    if collection != "osi/public_leak" or record.get("dataTruncated") is not True:
        return None
    size = record.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size < 65_536:  # a cut text is longer than its 64 KiB cut
        return PUBLIC_LEAK_NOTE.format("longer")
    shown = "{:.1f} MB".format(size / 1_000_000) if size >= 1_000_000 else "{} KB".format(round(size / 1000))
    return PUBLIC_LEAK_NOTE.format(shown)


def cap_record(record: Any, collection: str) -> Any:
    """``cap_strings`` for an action result record, except on the report collections. A source-cut
    ``osi/public_leak`` record also gets the ``data_note`` in action results, as the connector event does."""
    capped = record if collection in REPORT_COLLECTIONS else cap_strings(record)
    note = public_leak_note(collection, record) if isinstance(record, dict) else None
    return {**capped, "data_note": note} if note else capped


def cap_event(
    event: dict[str, Any], max_bytes: int = EVENT_CAP_BYTES, protected: frozenset[str] = frozenset()
) -> dict[str, Any]:
    """A flat connector event within ``max_bytes`` of JSON: strings capped first, then the largest value cut to half
    its kept length each round until the event fits. Non-string values are never touched. ``protected`` keys (the
    envelope keys and ``cve_ids``) count toward the size but are never cut."""
    out = {k: (v if k in protected else cap_strings(v)) for k, v in event.items()}
    full = {
        k: len(v) for k, v in event.items() if isinstance(v, str) and k not in protected
    }  # original lengths, for the marker
    kept = {k: min(n, STRING_CAP) for k, n in full.items()}

    def size() -> int:
        # UTF-8, not ASCII-escaped JSON: the default ensure_ascii counts a Cyrillic character as 6 bytes.
        return len(json.dumps(out, default=str, ensure_ascii=False).encode("utf-8"))

    while size() > max_bytes:
        key = max(kept, key=lambda k: kept[k], default=None)
        if key is None or kept[key] < 64:
            break  # nothing left worth cutting: the event is made of many small values
        kept[key] //= 2
        out[key] = _cut(event[key], kept[key])
    return out


def get_path(record: Any, path: str) -> Any:
    """Read ``a.b[0].c`` from nested dicts/lists; ``None`` when any step is missing."""
    node = record
    for segment in path.split("."):
        key, _, index = segment.partition("[")
        if key:
            if not isinstance(node, dict) or key not in node:
                return None
            node = node[key]
        if index:
            position = int(index.rstrip("]"))
            if not isinstance(node, list) or position >= len(node):
                return None
            node = node[position]
    return node


def record_id(profile: CollectionProfile, record: dict[str, Any]) -> str | None:
    value = get_path(record, profile.id_path)
    return str(value) if value not in (None, "") else None


def record_time_ms(profile: CollectionProfile, record: dict[str, Any], default: int) -> int:
    """Event time in epoch milliseconds from the first usable date on the record."""
    for path in profile.time_paths:
        parsed = _parse_iso_ms(get_path(record, path))
        if parsed is not None:
            return parsed
    return default


def cvss_label(value: Any) -> str:
    """``CVSS 7.5`` for a positive score, ``no CVSS`` when it is 0 (the unscored minority carries ``mergedCvss: 0``)
    or absent."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return "no CVSS"
    return "CVSS {:.1f}".format(value)


# Title parts rendered by a formatter whatever their value (absence included), instead of the raw value.
SUMMARY_FORMATTERS = {"mergedCvss": cvss_label}


def record_summary(profile: CollectionProfile, record: dict[str, Any]) -> str:
    """Short, secret-free description for the case title. Call it on the **masked** record (``mask_record``) - titles
    are masked whatever ``Mask sensitive data`` says."""
    parts = []
    for path in profile.summary_paths:
        value = get_path(record, path)
        if path in SUMMARY_FORMATTERS:
            parts.append(SUMMARY_FORMATTERS[path](value))
        elif value not in (None, "", [], {}):
            parts.append(str(value))
    summary = " / ".join(parts) if parts else (record_id(profile, record) or "")
    if len(summary) > SUMMARY_MAX_CHARS:
        summary = summary[: SUMMARY_MAX_CHARS - 1] + "…"
    return summary


# A CVE id as the CVE entity takes it - ASCII digits only (no `\d`), the whole value (fullmatch: no trailing newline).
# At most 7 digits after the year - an absurd id (thousands of digits) never becomes an entity or fills an event.
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
CVE_IDS_MAX = 5


def flatten_record(record: dict[str, Any]) -> dict[str, Any]:
    """``record`` as one flat object: nested keys joined by ``_``, list items numbered from 1, the objects and lists
    of a list numbered before its scalars. These are the keys of the SDK's ``dict_to_flat``, in its order - the
    ontology rows name them (``tests/test_core/test_flatten.py`` compares the two on every synthetic record).

    The values are the API's: a missing value (``null``, an empty string, list or object) is an empty field, and
    ``false`` and ``0`` stay what they are. The SDK's function writes ``null`` as the text ``None``, from which the
    ontology makes an entity of that name, and writes ``false`` and ``0`` as an empty field. ``record`` is not
    changed."""
    flat: dict[str, Any] = {}
    for key, value in record.items():
        for flat_key, flat_value in _flat_items(key, value):
            flat[flat_key] = flat_value  # two paths that flatten to one key: the later one wins
    return flat


def _flat_items(key: Any, value: Any) -> list[tuple[str, Any]]:
    if isinstance(value, dict):
        if not value:
            return [(key, "")]
        return [("{}_{}".format(key, sub_key), sub_value) for sub_key, sub_value in flatten_record(value).items()]
    if isinstance(value, list):
        if not value:
            return [(key, "")]
        items: list[tuple[str, Any]] = []
        scalars = []
        count = 1
        for item in value:
            if isinstance(item, dict):
                items.extend(
                    ("{}_{}_{}".format(key, count, sub_key), sub_value)
                    for sub_key, sub_value in flatten_record(item).items()
                )
                count += 1
            elif isinstance(item, list):
                items.extend(_flat_items("{}_{}".format(key, count), item))
                count += 1
            else:
                scalars.append(item)
        for item in scalars:
            items.append(("{}_{}".format(key, count), "" if item is None else item))
            count += 1
        return items
    return [(key, "" if value is None else value)]


# The event fields an ontology row reads, per collection (``ontology_mapping.yaml``; a test compares the two). Each
# is in every event of its collection - empty when the record has no value - so a row finds its field whatever the
# record held, and an empty field makes no entity.
ENTITY_FIELDS: dict[str, tuple[str, ...]] = {
    "compromised/account_group": (
        "service_domain",
        "login",
        "events_1_cnc_url",
        "events_1_client_ipv4_ip",
        "events_1_additionalData_indexed_pcname",
    ),
    "compromised/bank_card_group": (
        "cardInfo_number",
        "events_1_cnc_url",
        "events_1_cnc_domain",
        "events_1_cnc_ipv4_ip",
    ),
    "compromised/spd": ("value_bankCard_number",),
    "compromised/masked_card": ("cardInfo_number", "cnc_url", "cnc_ipv4_ip", "cnc_domain"),
    "compromised/access": ("target_host", "cnc_url", "cnc_ipv4_ip", "target_domain"),
    "compromised/breacheddb": ("email_1",),
    "osi/public_leak": ("linkList_1_link",),
    "osi/git_repository": ("name",),
    "darkweb/forums": ("post_url", "forum_host", "nickname"),
    "compromised/messenger": ("author_userName",),
    "compromised/discord": ("author_name",),
    "osi/vulnerability": ("cve_ids",),
}

FORUM_COLLECTION = "darkweb/forums"
_WHOLE_ADDRESS = re.compile(r"^https?://", re.IGNORECASE)
_NOT_IN_AN_ADDRESS = re.compile(r'[\s"<>]')
_BARE_HOST = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


def _address_parts(address: str) -> tuple[str, str] | None:
    """A whole address as ``(scheme://host[:port], everything after it)`` - a login in front of the host is left
    out, so it never reaches an entity - or ``None`` when it has no host."""
    try:
        parts = urlsplit(address)
        host = parts.hostname
    except ValueError:
        return None
    if not host:
        return None
    after = address[address.index(parts.netloc) + len(parts.netloc) :]
    return "{}://{}".format(parts.scheme.lower(), parts.netloc.rsplit("@", 1)[-1]), after


def forum_post_url(record: dict[str, Any]) -> str:
    """The whole address of a ``darkweb/forums`` post, or ``""``.

    The feed splits it: ``domain`` is the base address the post was collected from, scheme included (sometimes with
    a path), and ``url`` is the rest, relative to that base - by itself it cannot be opened, searched or blocked.
    The two are joined as text. Where the rest repeats what follows the base's host (``.../forum/`` and
    ``forum/123``, ``.../index.php?/`` and ``index.php?/topic/1``), it is read from the host: a reading of an
    ambiguous shape, right for the posts of a forum whose other posts do not repeat it. A ``url`` that is already a
    whole address is used as it is. No scheme is ever guessed: without a base that has one, or with markup or white
    space in either part, there is no address. A login in front of a host is dropped."""
    url, base = record.get("url"), record.get("domain")
    if not isinstance(url, str) or not url or _NOT_IN_AN_ADDRESS.search(url):
        return ""
    if _WHOLE_ADDRESS.match(url):
        whole = _address_parts(url)
        return "" if whole is None else whole[0] + whole[1]
    if not isinstance(base, str) or not _WHOLE_ADDRESS.match(base) or _NOT_IN_AN_ADDRESS.search(base):
        return ""
    whole = _address_parts(base)
    if whole is None:
        return ""
    origin, after = whole
    lead = after.lstrip("/")  # what follows the host: "forum/", "index.php?/", "index.php?", "" ...
    stem = lead.rstrip("/")
    if stem and (url == stem or url.startswith(stem + "/") or (stem.endswith(("?", "=")) and url.startswith(stem))):
        return "{}/{}".format(origin, url)
    base = origin + after
    if base.endswith(("/", "?", "=")) or url.startswith(("/", "?")):
        return base + url
    return base + "/" + url


def forum_host(record: dict[str, Any]) -> str:
    """The host a ``darkweb/forums`` post was collected from - the host of ``domain`` (a base address, not a host
    name) - or ``""``. ``forum`` is the forum's name and often another host than the one the post was read from."""
    base = record.get("domain")
    if not isinstance(base, str) or not base or _NOT_IN_AN_ADDRESS.search(base):
        return ""
    if _WHOLE_ADDRESS.match(base):
        try:
            return (urlsplit(base).hostname or "").lower()
        except ValueError:
            return ""
    return base.lower() if _BARE_HOST.match(base) else ""


def cve_ids(record: dict[str, Any]) -> str:
    """The CVE entities of an osi/vulnerability event - the record id when it is a CVE id, then the matching
    ``cveList`` entries; de-duplicated, at most ``CVE_IDS_MAX``, comma-joined (the ontology row's delimiter); ``""``
    when
    none. Scanner plugin ids (Nessus, ``MS:``, RHSA) never become CVE entities."""
    listed = record.get("cveList") if isinstance(record, dict) else None
    candidates = [record.get("id") if isinstance(record, dict) else None, *(listed if isinstance(listed, list) else [])]
    found: list[str] = []
    for value in candidates:
        if isinstance(value, str) and CVE_ID.fullmatch(value) and value not in found:
            found.append(value)
    return ",".join(found[:CVE_IDS_MAX])


def priority_for(record: dict[str, Any], default_priority: int) -> int:
    """SOAR priority from ``evaluation.severity``; ``default_priority`` when the block is absent."""
    severity = get_path(record, "evaluation.severity")
    if isinstance(severity, str):
        return SEVERITY_TO_PRIORITY.get(severity.lower(), default_priority)
    return default_priority


def _parse_iso_ms(value: Any) -> int | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1000)
