"""Entity enrichment and search shared by ``Enrich IoC``, ``Get Risk Score``, ``Search Compromised Email``,
``Search CVE``, ``Search TI`` and ``Get WHOIS``.

Each action does one thing and owns one property prefix on the entity (``Search TI`` owns none: a
pivot writes nothing), so a playbook can run any of them in any order and none erases another's
verdict:

- ``Enrich IoC`` (``GIB_TI_ioc_``): IP, domain, URL and hash entities - the kind is detected per
  entity - looked up on ``ioc/primary`` with the **quoted** ``q="<value>"`` form (the unquoted form
  tokenises: a domain returned 5,308 unrelated records, a URL none). Context, bounded records (masked only when the
  action's switch is on - Enrich IoC has none), and the feed's own ``riskScore`` as the score
  (``score_source: feed``). Private IPv4 space and internal host names are not looked up at all (nothing to find).
  It never calls the scoring API.
- ``Get Risk Score`` (``GIB_TI_score_``): IP, domain and URL (its host) entities scored by
  ``scoring/ip`` / ``scoring/domain``, one POST per 50 values, no lookups, no records.
- ``Search Compromised Email`` (``GIB_TI_email_``): ``/search`` (``email:<address>``, then the bare address) names the
  collections with a hit; the case-shaped ones (``compromised/*``, ``darkweb/forums``, ``osi/public_leak``,
  ``osi/git_repository``; narrowed by the ``Collections`` parameter) are then pulled cheap-first with the feed's field
  form
  where it has one (``email:`` / ``login:``), **filtered to the records that carry the address**,
  bounded, and masked (core/masking.py) only when ``Mask sensitive data`` is on (default off). Hunting rules apply
  server-side
  by default on these feeds and cannot be switched off: the search can only find what the tenant
  already monitors.
- ``Search CVE`` (``GIB_TI_cve_``): ``osi/vulnerability`` with ``q="CVE-..."``; the verdict comes
  from the record whose ``id`` is the CVE (fetched by one exact ``q=id:"..."`` lookup when the page
  does not hold it), else from the records listing it; exploit PoC bodies are masked only when ``Mask sensitive data``
  is on.
- ``Search TI`` (no prefix): IP, domain, URL and hash entities. Each entity is
  searched in a fixed list of collections for its type (``SEARCH_TARGETS``), one filtered pull each, or in the
  collections
  named in ``Collections``, which replaces the list; ``/search`` is asked only with ``Also ask global search`` on, after
  the pulls, and what it names beyond the list is pulled when in ``FEED_LIMITS`` and neither ``compromised/*`` nor
  tokenising, else left as a pointer. The value is the query (``ioc/primary`` quoted; a value holding a
  colon - a URL, an IPv6 - quoted everywhere, because a bare colon reads as ``<field>:<term>`` and the feeds answer
  400; the rest bare, or ``Search tag`` on a single named collection); ``attacks/phishing_group`` is
  asked for a URL's host (its ``phishing[].url`` is not searchable by ``q=``). **Filtered to the records that carry the
  value as a whole token.** ``/search`` ``count`` is token matches and is reported as ``search_count`` (informational),
  never as a match count. The grant list is read once before the first lookup: it proves the key and the URL, and tells
  a collection that is not granted (settled) from one that refused (unanswered) - it never gates a request. The result
  is the pivot; nothing is written to the entity.
- ``Get WHOIS`` (``GIB_TI_whois_``): ``utils/graph/ip`` / ``utils/graph/domain`` trimmed to the WHOIS
  fields (core/whois.py); a domain's 404 is "no record" only on an API URL some request has proven
  and whose grants list utils/graph; an IP never answers 404 (one is the route missing: FAILED).

Every record that reaches a result goes through ``mask_record`` when ``Mask sensitive data`` is on (default off) and is
string-capped (``cap_record``: every string over 65,536 characters cut with a marker, except on the report feeds) either
way; logs, output messages, insights and entity properties never carry a record value. Every action
writes a result JSON with a **stable schema** - see ``Enrichment.as_dict``.

Time: an action must end inside its platform deadline or nothing is written. After
``TIME_BUDGET_FRACTION`` of it no further entity is started; the verdicts obtained so far are
written and the rest is listed in ``summary.pending``. Within an entity, its slice of the budget is
checked before every further collection pull. The same holds when a lookup fails mid-run: what was
completed is written, then the action ends FAILED with the error. An entity whose answer is
*unknown* (a lookup cut before any match, a collection it could not search, a ``/search`` or scoring
request the server rejected) is never written as "not found" or "Unknown" over an earlier verdict -
it stays pending.

Per-collection failure model of the two search actions: after ``/search`` answered
on this API URL with this key (``Search TI``: after the grant list was read), a collection's ``/updated`` answering 403
(not granted, or the
transient nginx burst), 404 (not available at this API), a first-page 400 twice (a cold query or an
unparseable value; only a first-page 400 is retried, once, within the entity's slice - a later-page 400
keeps the pages read and is never retried), a 5xx after the SDK's retries, or dropping the connection
after them is **that collection's** condition: a note on the entity, the other collections go on, the entity is pending
when nothing matched anywhere. 401, 429, a timeout, a TLS failure and a wrong shape are the run's
condition and end it FAILED with the results obtained so far kept.

``/search`` stops at ~50 s with ``null`` or a partial list, so an answer at or
after ``SEARCH_DEADLINE_SUSPECT`` is *incomplete* - pending when nothing was found, a ``partial:`` note otherwise; the
two search actions set each entity's slice as the poller's deadline, so no transport retry starts past it and such a
stop
is that collection's (or that ``/search``'s) time budget, never the run's; breacheddb gets up to
``BREACHED_ATTEMPTS`` attempts on a first-page 400, each with ``BREACHED_ATTEMPT_SECONDS`` left; an exactly
counted collection left unread says how many records ``/search`` reported; collections listed in ``Collections``
are pulled whatever ``/search`` answered; an incomplete run never overwrites an earlier *found* e-mail verdict, except
when only the plain form was incomplete and the earlier verdict named none of messenger, git repository or discord.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
import traceback
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit, urlunsplit

import validators
from ciaops.collections_meta import TICollections
from ciaops.exception import NotFoundException
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import EntityTypes

from .case_feeds import CASE_COLLECTIONS, LIST_BOUND, bound_lists, cap_record, get_path
from .config import Config
from .connector_common import TIME_BUDGET_FRACTION
from .errors import DrainInterrupted, IntegrationError, UnexpectedResponseError, classify
from .feed import (
    EXPLICITLY_SCOPED,
    FEED_LIMITS,
    WALK_STALLED,
    create_update_walk,
    drain,
    is_tie_safe,
    raw_items,
    walk_stalled,
)
from .ioc_feed import HASH_KEYS, IOC_COLLECTION
from .links import PORTAL_HOSTS, insight_hosts
from .links import safe_link as _safe_link
from .masking import MASK_DEFAULT, PARAM_MASK, mask_record
from .scoring import (
    DEFAULT_SUSPICIOUS_THRESHOLD,
    NO_SCORE,
    SOURCE_FEED,
    SOURCE_NONE,
    SOURCE_UNAVAILABLE,
    Score,
    batches,
    derived_from_cvss,
    derived_from_severity,
    internal_ip_reason,
    is_suspicious,
    score_domains,
    score_ips,
    unsupported_domain_reason,
    unsupported_ip_reason,
)
from .transport import ResponseTooLarge
from .utils_manager import GIBConnector
from .whois import KIND_DOMAIN as WHOIS_DOMAIN
from .whois import KIND_IP as WHOIS_IP
from .whois import is_found as whois_found
from .whois import trim as trim_whois

KIND_IP = "ip"
KIND_DOMAIN = "domain"
KIND_URL = "url"
KIND_HASH = "hash"
KIND_EMAIL = "email"
KIND_CVE = "cve"

# The actions, and the entity property prefix each one owns (replaced wholesale by a re-run of that
# action, never touched by another). The platform shows the properties in the entity view.
ACTION_IOC = "ioc"
ACTION_SCORE = "score"
ACTION_EMAIL = "email"
ACTION_CVE = "cve"
ACTION_SEARCH = "search"
ACTION_WHOIS = "whois"
# What an output message calls the entities of an action: the analyst's word, not the key above.
ACTION_NOUN = {ACTION_IOC: "IoC", ACTION_EMAIL: "e-mail", ACTION_CVE: "CVE"}


def entity_word(action: str) -> str:
    """The word a message puts before "entities" for ``action``, with its space - or nothing: the key is never
    shown."""
    word = ACTION_NOUN.get(action)
    return word + " " if word else ""


PREFIX_IOC = "GIB_TI_ioc_"
PREFIX_SCORE = "GIB_TI_score_"
PREFIX_EMAIL = "GIB_TI_email_"
PREFIX_CVE = "GIB_TI_cve_"
PREFIX_WHOIS = "GIB_TI_whois_"
# Search TI owns no prefix: a pivot writes nothing to the entity.
PREFIXES: dict[str, str] = {
    ACTION_IOC: PREFIX_IOC,
    ACTION_SCORE: PREFIX_SCORE,
    ACTION_EMAIL: PREFIX_EMAIL,
    ACTION_CVE: PREFIX_CVE,
    ACTION_WHOIS: PREFIX_WHOIS,
}
# How an entity kind reads in an insight.
KIND_LABELS: dict[str, str] = {
    "ip": "IP",
    "domain": "domain",
    "url": "URL",
    "hash": "hash",
    "email": "e-mail",
    "cve": "CVE",
}
# Which kinds each action handles; the kind is detected per entity from its SOAR entity type.
IOC_KINDS = (KIND_IP, KIND_DOMAIN, KIND_URL, KIND_HASH)
SCORE_KINDS = (KIND_IP, KIND_DOMAIN, KIND_URL)
WHOIS_KINDS = (KIND_IP, KIND_DOMAIN)
ACTION_KINDS: dict[str, tuple[str, ...]] = {
    ACTION_IOC: IOC_KINDS,
    ACTION_SCORE: SCORE_KINDS,
    ACTION_EMAIL: (KIND_EMAIL,),
    ACTION_CVE: (KIND_CVE,),
    ACTION_SEARCH: IOC_KINDS,
    ACTION_WHOIS: WHOIS_KINDS,
}
# Actions with a score, a threshold and an insight.
SCORED_ACTIONS = (ACTION_IOC, ACTION_SCORE, ACTION_EMAIL, ACTION_CVE)
# Actions that read one licensed collection directly: a 403 there is the key *or* the missing grant.
LICENSED_LOOKUP_ACTIONS = (ACTION_IOC, ACTION_EMAIL, ACTION_CVE)
# Actions with a `Max records` parameter (bounded record pulls).
RECORD_ACTIONS = (ACTION_IOC, ACTION_EMAIL, ACTION_CVE, ACTION_SEARCH)

# SOAR entity types per kind. Anything else on the case is skipped, not failed.
ENTITY_TYPES_BY_KIND: dict[str, frozenset[str]] = {
    KIND_IP: frozenset({EntityTypes.ADDRESS}),
    KIND_DOMAIN: frozenset({
        EntityTypes.HOSTNAME,
        EntityTypes.DOMAIN,
        EntityTypes.SOURCEDOMAIN,
        EntityTypes.DESTINATIONDOMAIN,
    }),
    KIND_URL: frozenset({EntityTypes.URL}),
    KIND_HASH: frozenset({EntityTypes.FILEHASH, EntityTypes.PARENTHASH, EntityTypes.CHILDHASH}),
    KIND_EMAIL: frozenset({EntityTypes.USER}),
    KIND_CVE: frozenset({EntityTypes.CVE, EntityTypes.CVEID}),
}

VULNERABILITY_COLLECTION = "osi/vulnerability"
# Legacy slugs /search (and the grant list) still answer with -> the collection they belong to: the client library's own
# table (ciaops 3.4.0). A translated slug that is still unknown is skipped (logged, noted), never sent to the SDK;
# a test pins that every alias leads to a collection of FEED_LIMITS.
SEARCH_SLUGS: dict[str, str] = dict(TICollections.SEARCH_ALIASES)
# Feeds that split the query on punctuation: a bare q=<ip> matches every record holding
# one of its octets. Search TI pulls them only when named in Collections (then the whole-token filter
# does the work) and otherwise reports the /search count with a note.
TOKENISING_COLLECTIONS: frozenset[str] = frozenset({
    "malware/signature",
    "malware/config",
    "malware/yara",
    "malware/malware",
    "attacks/phishing_kit",
})
# attacks/phishing_group does not match a URL by q= in either form (`phishing[].url` is not searchable); the
# URL's host matches, bare or quoted. Search TI pulls it with the host.
PHISHING_GROUP = "attacks/phishing_group"
# The collections Search TI asks directly, per entity type, in pull order - /search is not the discovery step (it
# stops at ~50 s and names collections whose records cannot be found). Every entry is in FEED_LIMITS (only collections
# the integration knows from ciaops are requested). attacks/ddos is last where it is a target: it is scoped to the
# account's hunting rules, says nothing unless it kept a record and, last, can delay no other collection.
# attacks/phishing_group is not an IP target (it never answers an IP query); osi/public_leak is not a domain target.
SEARCH_TARGETS: dict[str, tuple[str, ...]] = {
    KIND_IP: (
        IOC_COLLECTION,
        "malware/cnc",
        "hi/threat",
        "apt/threat",
        "suspicious_ip/scanner",
        "suspicious_ip/tor_node",
        "suspicious_ip/open_proxy",
        "suspicious_ip/socks_proxy",
        "suspicious_ip/vpn",
        "hi/open_threats",
        "attacks/deface",
        "attacks/ddos",
    ),
    KIND_DOMAIN: (
        IOC_COLLECTION,
        "malware/cnc",
        "hi/threat",
        "apt/threat",
        PHISHING_GROUP,
        "attacks/deface",
        "hi/open_threats",
        "attacks/ddos",
    ),
    KIND_URL: (
        IOC_COLLECTION,
        "malware/cnc",
        "hi/threat",
        "apt/threat",
        PHISHING_GROUP,
        "attacks/deface",
        "hi/open_threats",
    ),
    KIND_HASH: (IOC_COLLECTION, "hi/threat", "apt/threat", "malware/config", "hi/open_threats", "attacks/phishing_kit"),
}
# How a collection got onto an entity's list (the `via` key of the result's collections[]).
VIA_TARGET, VIA_COLLECTIONS, VIA_SEARCH = "target", "collections", "search"
# The optional /search step (off by default): it is started only with this many seconds left in the
# entity's slice - /search takes 45-52 s on most calls.
SEARCH_OPTION_SECONDS = 55.0
SEARCH_NOT_ASKED_WHY = (
    "Group-IB /search was not asked: less than 55 s were left in this entity's time budget - "
    "collections outside the default list were not named"
)
SEARCH_OPTION_FAILED = "Group-IB /search {}: collections outside the default list were not named"
# What a settled collection reads as in the result's collections[].status.
STATUS_SEARCHED = "searched"
STATUS_SCOPED = "searched within your hunting rules"
# A scoped collection *on the entity's list* whose request failed says so
# in the JSON - its row's status and one note with the failure class, fixed words. Never in the insight, never pending.
STATUS_SCOPED_FAILED = "not searched"
SCOPED_FAILED_NOTE = "{} was not searched ({}); it is searched within your hunting rules only"
STATUS_NOT_GRANTED = "not granted"
STATUS_NOT_AVAILABLE = "not available at this API (HTTP 404)"
BUDGET_POINTER = "list them in Collections to search them"
# An entity none of whose collections answered - every one refused with a 403 or a 404 - is never "not found": the run
# shows it as a failure. Fixed words: no server text, no value.
NOTHING_AVAILABLE_WHY = "no collection on its list is available to this account (HTTP 403 or 404)"
SEARCH_NOTHING_AVAILABLE = (
    "Search TI: no collection on the list is available to this account (every one answered HTTP 403 or 404): check the "
    "account's licence and the API URL, or name collections this account is granted in Collections - Ping lists them."
    # Every collection answering 403 is also what the API's temporary account-wide block
    # looks like after the grant read succeeded - the same sentence as the run-level 401 / 403 message.
    " Or a temporary account-wide block after many requests - wait a few minutes and run the action again."
)
# A scoped collection that is the *whole* list and whose request failed is never "not found in 0 collections" - the
# entity is pending, and a run where that is every looked-up entity ends FAILED. Whenever another collection is on the
# list, a failed scoped collection never leaves the entity pending. Fixed words: the slug and the failure class.
SCOPED_ONLY_FAILED_WHY = "{} - the only collection on its list - could not be searched ({})"
SEARCH_SCOPED_FAILED = (
    "Search TI: {} - the only collection on the list - could not be searched ({}): run the action again."
)
# The scoped collection of the list *failed* and every other listed collection answered 403
# or 404 - nothing was examined, but "every one answered HTTP 403 or 404" would be untrue. Fixed words: slug and class.
UNEXAMINED_WHY = (
    "nothing on its list could be searched: {} could not be searched ({}) and every other collection "
    "answered HTTP 403 or 404"
)
SEARCH_UNEXAMINED = (
    "Search TI: nothing on the list could be searched - {} could not be searched ({}) and every other collection "
    "answered "
    "HTTP 403 or 404: run the action again; if it repeats, check the account's licence and the API URL."
)
SCOPED_ONLY_NOT_FOUND = "Group-IB TI: {} not found in {} (searched within your hunting rules)."
# A scoring route answering one of these is a per-route condition, not a credentials problem:
# 403 = the route is not in the account's grants, 400 = the server could not parse one value of the
# batch. A 401 still fails the run.
TOLERATED_SCORING_STATUSES = (400, 403)
# A collection's /updated answering 403 after /search succeeded: the code cannot tell a missing grant
# from the API's transient nginx burst of 403s, so the note says both.
REFUSED_WHY = "not granted to this account, or a transient refusal; re-run to confirm"
NOT_AVAILABLE_WHY = "the collection is not available at this API"
NOT_SEARCHED = ": not searched"  # the collection answered 403/404/5xx or dropped before its first page
NOT_FULLY_SEARCHED = ": not fully searched"  # refused part-way through, before any matching record
# /search itself answering 400: a per-entity condition (the value), named without the server's text.
SEARCH_400_WHY = "Group-IB /search rejected the query (HTTP 400): the value cannot be parsed, or the API key is stale"
# Fixed text: the live 400 envelopes echo part of the query value, and ciaops quotes them as "Server said: ..." -
# that text never reaches run history, the JSON or the log.
WHOIS_400_WHY = (
    "utils/graph answered HTTP 400: the WHOIS route could not parse the value - check it; a valid value "
    "that repeats this needs a report"
)
# Search Compromised Email asks /search with the `email:` field form first - it
# names compromised/breached within seconds where the bare form stops at the server's ~50 s cut - and then with the bare
# address, which alone names compromised/messenger, osi/git_repository and compromised/discord.
# The named collections merge by the larger count, as Search TI merges a URL's two forms.
EMAIL_SEARCH_QUERY = "email:{}"
# An answer at or after this many seconds is the server's ~50 s cut,
# whatever its body - incomplete, never "nothing found". The timer includes urllib3's own retries, so a fast
# null that was retried reads as incomplete: the safe side.
SEARCH_DEADLINE_SUSPECT = 45.0
SEARCH_LATE_WHY = "Group-IB /search did not finish (answered after {:.1f} s, its ~50 s limit): not searched - re-run"
SEARCH_LATE_PARTIAL = "partial: Group-IB /search did not finish ({:.1f} s): other collections may not have been named"
# The collections only the bare form names.
BARE_ONLY_COLLECTIONS = frozenset({"compromised/messenger", "osi/git_repository", "compromised/discord"})
# The plain form not sent because the entity's slice was spent after the `email:` form's pulls.
BARE_NOT_ASKED_WHY = (
    "Group-IB /search (plain form) was not asked: this entity's time budget was spent - messenger, git repository and "
    "discord "
    "may not have been named - re-run"
)
# The plain form rejected (400) or stopped by the deadline after the `email:` form completed.
BARE_FAILED_WHY = (
    "Group-IB /search (plain form) {}: messenger, git repository and discord may not have been named - re-run"
)
# The bare form late after the `email:` form completed - only the bare-only collections are unknown.
BARE_LATE_WHY = (
    "Group-IB /search (plain form) did not finish ({:.1f} s): messenger, git repository and discord may "
    "not have been named - re-run"
)
# A URL's host query not sent because the entity's slice was spent (Search TI, option on: a note).
HOST_NOT_ASKED_PARTIAL = (
    "partial: Group-IB /search was not asked for the URL's host (time budget spent): other "
    "collections may not have been named"
)
# A /search request stopped by the entity's deadline (the request's time budget, core/transport.py) - the entity's
# pending reason, never a FAILED run.
SEARCH_DEADLINE_WHY = "Group-IB /search did not answer within the time budget - re-run"
# The Search TI insight's sentence when /search was incomplete.
SEARCH_SLOW_SENTENCE = "Group-IB /search did not finish (~50 s limit): other collections may also mention it"
# An incomplete run never overwrites an earlier found GIB_TI_email_* verdict (see _incomplete_over_earlier).
EARLIER_KEPT = "earlier verdict kept: this run was incomplete"
# The collections whose `email:`-form /search count equals the direct count - the only ones
# whose count a note shows. Elsewhere /search is unscoped (discord) and the count is not shown.
EXACT_COUNT_COLLECTIONS = frozenset({"compromised/breacheddb", "compromised/account_group"})
# Not-read classes (`_reason_class`) that are deterministic, not transient: they do not hold an earlier verdict back.
# The size cap too - a record over it stays over it, so it must not hold an earlier found verdict for ever.
_SETTLED_CLASSES = frozenset({"HTTP 403", "HTTP 404", "page cap", "size cap"})
# The breacheddb pull. A cold answer takes 48-60 s and often comes back as an empty-body 400 (transient: the same
# query later succeeds) - a first-page 400 is attempted at most BREACHED_ATTEMPTS times in all, each attempt (the first
# one included) only while the entity's slice has BREACHED_ATTEMPT_SECONDS left. A dropped connection is the library's
# to
# retry inside the slice (the request's time budget), never the app's.
BREACHED_COLLECTION = "compromised/breacheddb"
BREACHED_ATTEMPTS = 3
BREACHED_ATTEMPT_SECONDS = 65.0
BREACHED_NOT_STARTED = "not started - less than one attempt's time (65 s) left in this entity's time budget"
_ATTEMPT_WORDS = {2: "twice", 3: "three times"}
# Search Compromised Email: the query form per collection (breacheddb accepts
# `email:`, account_group `login:`; the others have no field form). The whole-address filter stays as
# the second line of defence either way. Search TI never uses these: they are exact login matches.
EMAIL_QUERY_FIELD: dict[str, str] = {"compromised/breacheddb": "email", "compromised/account_group": "login"}
# Pull order within an entity: cheap feeds first, the heavy ones last, so a slow cold query spends
# only what is left of the entity's budget slice. A cold breacheddb query takes 48-60 s.
PULL_LATE: dict[str, int] = {"osi/public_leak": 1, "compromised/breacheddb": 2}
COLD_QUERY_WHY = "a cold query on this feed (breacheddb needs 48-60 s) or a value the feed cannot parse"
# Page size of a *filtered* pull: the server answers q=<value> with every token match, so paging at
# `Max records` would take hundreds of calls. The feed's cap, bounded here - osi/public_leak keeps its
# own 30 (records weigh MBs).
FILTERED_PAGE_CAP = 500
# Pages a filtered pull reads at most: without a platform deadline (the SDK's default is 0, i.e. none) the only
# bound on a value with many token matches and no whole-token hit would be the feed itself. The deadline, when there is
# one, still cuts earlier.
FILTERED_PAGE_CAP_PAGES = 20
# Per-feed overrides below the cap: breacheddb at 50: with the `email:` field query every record matches, so one page
# is the answer, and <= 50 stays clear of the API's unserializable-record 500 (one such record makes every page of size
# >= 100 at that cursor a 500 after all retries).
# hi/open_threats at 50: a record weighs 50-70 KB, so a full page of a busy value would be tens of MB.
FILTERED_PAGE_SIZES: dict[str, int] = {"compromised/breacheddb": 50, "hi/open_threats": 50}
# ... and paged at `Max records` when that is smaller (min(Max records, 50)).
PAGE_AT_MAX_RECORDS = frozenset({"compromised/breacheddb"})
# Share of the platform's JSON size cap (`max_json_result_size`, 15 MB by default) the result may
# use; above it the records are dropped from the result rather than the whole run failing.
RESULT_SIZE_SHARE = 0.8

# The monotonic clock (same one as core.feed); tests swap it.
_clock = time.monotonic

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_HEX = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$", re.IGNORECASE)


DROP_NOTE = "{} record(s) omitted, largest first: the result would exceed the platform's JSON size limit"


def _plan_drops(ranked: list[Any], total: float, budget: float, note_cost: int) -> list[int]:
    """Indexes of ``ranked`` (``(size, owner, ...)``, largest first) to drop until the total, plus one note of
    ``note_cost`` bytes per owner dropped from, fits ``budget`` (the notes are appended after the
    drops, so a plan that ignored them could end just over the budget and trip the drop-everything fallback)."""
    plan: list[int] = []
    owners: set[Any] = set()
    reserve = 0
    for index, row in enumerate(ranked):
        if total + reserve <= budget:
            break
        size, owner = row[0], row[1]
        plan.append(index)
        total -= size
        if owner not in owners:
            owners.add(owner)
            reserve += note_cost
    return plan


def kind_of(entity_type: str, kinds: tuple[str, ...]) -> str | None:
    """The kind (among ``kinds``) a SOAR entity type maps to, or ``None``."""
    return next((k for k in kinds if entity_type in ENTITY_TYPES_BY_KIND[k]), None)


def detect(kind: str, identifier: str) -> str | None:
    """The lookup value for ``identifier`` as a ``kind``, or ``None`` when it is not one."""
    value = (identifier or "").strip()
    if not value or '"' in value:
        return None
    if kind == KIND_IP:
        # `ipaddress`, not `validators.ipv4/ipv6`: the latter accept a CIDR range, which is not an address and
        # must not reach the API - a range on the case is skipped like any other
        # entity that is not an IoC.
        return _canonical_ip(value)
    if kind == KIND_DOMAIN:
        # Lower-case, no trailing dot, punycode: the graph ignores case but answers 404 to a trailing dot and
        # to a Unicode IDN, while the `xn--` form answers 200. The feeds hold the
        # ASCII form too. The entity identifier is left as entered - only the value that is sent changes.
        value = _idna(value)
        return value if value and validators.domain(value) else None
    if kind == KIND_URL:
        # Credentials in a URL (`user:secret@host`) are the analyst's or the victim's, never a lookup key: they are
        # dropped before the value goes anywhere. Everything else as entered.
        return _without_userinfo(value) if validators.url(value) else None
    if kind == KIND_HASH:
        return value.lower() if _HEX.match(value) else None
    if kind == KIND_EMAIL:
        value = value.lower()
        return value if validators.email(value) else None
    if kind == KIND_CVE:
        return value.upper() if _CVE.match(value) else None
    raise ValueError(f"unknown enrichment kind {kind!r}")


def original_identifier(entity: Any) -> str:
    """The identifier as the analyst entered it: the platform uppercases ``identifier`` and keeps
    the original in ``additional_properties.OriginalIdentifier`` - which matters for URL paths."""
    props = entity.additional_properties or {}
    return str(props.get("OriginalIdentifier") or entity.identifier or "")


def url_host(url: str) -> str | None:
    host = (urlsplit(url).hostname or "").rstrip(".")
    return host or None


def _without_userinfo(url: str) -> str:
    """``url`` with its userinfo (``user:secret@``) removed; the host, port, path, query and fragment stay as
    entered."""
    parts = urlsplit(url)
    if "@" not in parts.netloc:
        return url
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[1], parts.path, parts.query, parts.fragment))


def _idna(host: str) -> str | None:
    """``host`` lower-cased, without a trailing dot, in its ASCII (``xn--``) form - or ``None`` when the name
    cannot be sent as itself. Python's codec is IDNA 2003, which *maps* what IDNA 2008 (the registries) rejects
    or keeps - ``ß`` -> ``ss``, a zero-width joiner dropped, a final sigma folded - so such a value would be looked
    up, scored and attributed as another, existing domain. The encoding must round-trip, else the name is
    skipped (the ``idna`` package, IDNA 2008, is the proper fix)."""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return None
    if host.isascii():
        return host
    try:
        encoded = host.encode("idna").decode("ascii")
        if encoded.encode("ascii").decode("idna") != host:
            return None
    except UnicodeError:
        return None
    return encoded


def _url_host_ascii(url: str) -> str | None:
    """A URL's host as the feeds hold it: an IPv6 literal as it is, a name in its ``xn--`` form (``None`` when
    IDNA cannot round-trip it - then the URL is searched as entered only)."""
    host = url_host(url)
    if not host or ":" in host:
        return host
    return _idna(host)


def _is_ip(value: str) -> bool:
    return _canonical_ip(value) is not None


def _canonical_ip(value: str) -> str | None:
    """``value`` as the canonical address text (IPv6 compressed and lower-case, a scope id such as ``%eth0``
    dropped), or ``None`` when it is not an address. Firewalls and SIEMs export IPv6 expanded or upper-case;
    the feeds hold the canonical form, and the whole-token matcher and ``_element_score`` compare text, so a
    verbatim value missed every record. An IPv4-mapped IPv6 address
    (``::ffff:a.b.c.d`` - how dual-stack servers log an IPv4 client) is the IPv4 address: its canonical IPv6 text
    is hex (``::ffff:cb00:7105``), which no feed holds and no scoring route takes. The
    entity's identifier is not changed - only the value that is searched."""
    try:
        address = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped) if mapped is not None else str(address)


def _unsupported_reason(kind: str, value: str) -> str | None:
    """Why ``value`` is not worth a lookup (nothing to find); ``None`` when it is. `detect` has already
    rejected anything that is not an address, so `internal_ip_reason` is read as it is (both IP versions: a
    global IPv6 is still looked up in the feeds)."""
    if kind == KIND_IP:
        return internal_ip_reason(value)
    if kind == KIND_DOMAIN:
        return unsupported_domain_reason(value)
    if kind == KIND_URL:
        host = url_host(value)
        if host and _is_ip(host):
            reason = internal_ip_reason(host)
            return f"the URL's host is a {reason}" if reason else None
        return unsupported_domain_reason(host) if host else None
    return None


@dataclass(slots=True)
class Enrichment:
    """One entity's verdict (or search result) for one action. ``as_dict`` is the stable result schema."""

    entity: str
    value: str
    kind: str
    threshold: int
    action: str = ACTION_IOC
    host: str | None = None  # Get Risk Score on a URL: the host that was scored
    found: bool = False
    score: Score = field(default_factory=lambda: NO_SCORE)
    collections: dict[str, int] = field(default_factory=dict)  # collection -> records returned
    records: dict[str, list[Any]] = field(
        default_factory=dict
    )  # collection -> bounded records (masked when the switch is on)
    context: dict[str, Any] = field(default_factory=dict)
    portal_link: str | None = None
    notes: list[str] = field(default_factory=list)
    done: bool = False  # the action completed for this entity; only then is the verdict written
    pending_reason: str | None = None  # why an entity that was started is not done (for the output message)
    scoring_refused: int | None = None  # Get Risk Score: the 403/404 the route answered for this entity's batch
    scoring_transient: bool = (
        False  # … and the route had already answered in this run (a transient refusal, not a grant)
    )
    queried: bool = False  # a request was made for this entity (it was not skipped as private, internal or unsupported)
    search_counts: dict[str, int] = field(
        default_factory=dict
    )  # Search TI: every collection /search named -> its token-match count
    pulled: set[str] = field(default_factory=set)  # Search TI: the collections a pull was attempted on
    whois: dict[str, Any] = field(default_factory=dict)  # Get WHOIS: the trimmed body
    whois_domain: str | None = (
        None  # Get WHOIS: the registrable domain whose record was used (None for an IP or no record)
    )
    too_large: bool = False  # Get WHOIS: the answer passed the utils/graph cap; `whois` holds what arrived before it
    # Search TI insight, captured at pull time - before the result-size trim:
    confirmed: dict[str, tuple[int, bool, list[tuple[str, str | None]]]] = field(
        default_factory=dict
    )  # slug -> (records kept, Max records reached, first (id, link)s)
    not_searched: dict[str, str] = field(
        default_factory=dict
    )  # slug -> reason class ("HTTP 503", "connection", "page cap", "time budget" ...)
    unpulled: dict[str, str] = field(
        default_factory=dict
    )  # slug named by /search, not pulled by policy -> how to pull it
    partial: dict[str, str] = field(default_factory=dict)  # slug -> why its kept count is incomplete (reason class)
    # Why /search's answer is incomplete - the pending reason when nothing was found - and the
    # note added when records were found anyway.
    search_incomplete: str | None = None
    search_partial: str | None = None
    earlier_verdict: bool = False  # the entity's earlier run of this action found it (GIB_TI_email_found "True")
    bare_only: bool = False  # the incompleteness is the late plain form's alone (messenger, git, discord)
    earlier_bare_only: bool = False  # the earlier found verdict named a bare-only collection (GIB_TI_email_collections)
    # Search Compromised Email: (id, the record's own portal link) of the first records kept per collection, taken at
    # pull time - the result-size guard may drop the records themselves later.
    record_refs: dict[str, list[tuple[str, Any]]] = field(default_factory=dict)
    link_hosts: frozenset[str] = (
        frozenset()
    )  # hosts a shown portal link may point to - set by the run (the portal, the API URL's own)
    held: bool = False  # found, but incomplete over an earlier verdict - nothing written, the result JSON keeps it
    # Search TI asks its targets directly:
    plan: list[str] = field(default_factory=list)  # the collections on this entity's list, in pull order
    via: dict[str, str] = field(default_factory=dict)  # slug -> "target" | "collections" | "search"
    settled: dict[str, str] = field(default_factory=dict)  # slug -> why it is settled (not granted, not at this API)
    reports: list[dict[str, Any]] = field(default_factory=list)  # the kept report records, built at pull time
    display: dict[str, list[str]] = field(default_factory=dict)  # slug -> the display fields of its insight segment
    seen: dict[str, dict[str, Any]] = field(default_factory=dict)  # slug -> what every matching record read said
    more: set[str] = field(default_factory=set)  # slugs whose paging stopped before the feed was exhausted
    scoped_failed: dict[str, str] = field(
        default_factory=dict
    )  # a scoped slug on the list -> why its request failed (class)
    unexamined: tuple[str, tuple[str, ...]] | None = (
        None  # (the failed scoped slugs, their classes) when the rest of the list refused
    )
    scoped_only_failed: tuple[str, tuple[str, ...]] | None = (
        None  # (the list, the failure classes) when that failed list is all scoped
    )

    def hide_unconfirmed_scoped(self) -> None:
        """An explicitly scoped collection (attacks/ddos) is shown only when its scoped pull kept records. Otherwise it
        is dropped from every Search TI surface - the row, the insight, the notes - whatever the path (not pulled,
        nothing kept, a token-only page, not searched): its /search count is unscoped by nature and would say that hits
        exist."""
        for slug in EXPLICITLY_SCOPED - set(self.confirmed):
            for table in (
                self.search_counts,
                self.not_searched,
                self.unpulled,
                self.partial,
                self.collections,
                self.records,
                self.settled,
                self.display,
                self.seen,
            ):
                table.pop(slug, None)
            # A note naming several collections keeps the others (a budget note lists the ones not started).
            notes = [n.replace(f", {slug}", "").replace(f"{slug}, ", "") for n in self.notes]
            self.notes = [n for n in notes if slug not in n]
            if slug in self.scoped_failed:
                # It was asked directly (on the list, not because the unscoped /search named it) and the request
                # failed - the JSON must not read "searched". One fixed note; everything else about it stays hidden.
                self.notes.append(SCOPED_FAILED_NOTE.format(slug, self.scoped_failed[slug]))

    def status_of(self, slug: str) -> str:
        """What happened to one collection of a Search TI entity - fixed words only."""
        if slug in EXPLICITLY_SCOPED and slug not in self.confirmed:
            return STATUS_SCOPED_FAILED if slug in self.scoped_failed else STATUS_SCOPED
        if slug in self.settled:
            return self.settled[slug]
        if slug in self.not_searched:
            return f"not searched: {self.not_searched[slug]}"
        if slug in self.partial:
            return f"partial: {self.partial[slug]}"
        if slug in self.pulled:
            return STATUS_SEARCHED
        return self.unpulled.get(slug, "not searched")

    @property
    def is_suspicious(self) -> bool:
        return is_suspicious(self.score.value, self.threshold)

    @property
    def prefix(self) -> str:
        return PREFIXES[self.action]

    def as_dict(self, *, include_records: bool = True) -> dict[str, Any]:
        """The stable result schema. The per-entity JSON leaves ``records`` (and the WHOIS history) out:
        they are in ``JsonResult`` already and the platform measures both against one size cap."""
        head = {"entity": self.entity, "value": self.value, "entity_type": self.kind}
        if self.action == ACTION_SCORE:
            return {
                **head,
                "host": self.host,
                **self.score.as_dict(),
                "is_suspicious": self.is_suspicious,
                "threshold": self.threshold,
                "notes": self.notes,
            }
        if self.action == ACTION_WHOIS:
            trimmed = (
                self.whois if include_records else {k: v for k, v in self.whois.items() if k not in ("dns", "parsed")}
            )
            # `too_large` only on an answer over the cap: the row schema is unchanged otherwise.
            return {
                **head,
                "found": self.found,
                **({"too_large": True} if self.too_large else {}),
                "whois": trimmed,
                "whois_domain": self.whois_domain,
                "notes": self.notes,
            }
        if self.action == ACTION_SEARCH:
            self.hide_unconfirmed_scoped()
            # Every collection on the entity's list - a target that answered empty included - then what
            # /search named beyond it. A scoped collection (attacks/ddos) without a kept record is listed only when it
            # was asked, as "searched within your hunting rules"; its /search count is never shown.
            listed = [
                slug
                for slug in dict.fromkeys([*self.plan, *self.search_counts])
                if slug in self.confirmed
                or slug not in EXPLICITLY_SCOPED
                or slug in self.pulled
                or slug in self.scoped_failed  # on the list, never started
            ]
            return {
                **head,
                "found": self.found,
                "collections": [
                    {
                        "collection": slug,
                        "pulled": slug in self.pulled,
                        "records": self.collections.get(slug, 0),
                        "search_count": None if slug in EXPLICITLY_SCOPED else self.search_counts.get(slug),
                        "via": self.via.get(slug, VIA_SEARCH),
                        "status": self.status_of(slug),
                    }
                    for slug in listed
                ],
                "reports": self.reports,
                **({"records": self.records} if include_records else {}),
                "notes": self.notes,
            }
        return {
            **head,
            "found": self.found,
            **self.score.as_dict(),
            "is_suspicious": self.is_suspicious,
            "threshold": self.threshold,
            "collections": [{"collection": c, "records": n} for c, n in self.collections.items()],
            "context": self.context,
            "portal_link": self.portal_link,
            "notes": self.notes,
            **({"records": self.records} if include_records else {}),
        }

    def properties(self) -> dict[str, str]:
        """Entity additional properties under this action's prefix (the platform stores strings)."""
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if self.action == ACTION_WHOIS:
            rng = self.whois.get("range") if isinstance(self.whois.get("range"), dict) else {}
            props: dict[str, Any] = {
                k: self.whois.get(k) or ""
                for k in ("registrar", "created", "updated", "expires", "asn", "country", "netname", "provider")
            }
            props.update({
                "range": "{} - {}".format(rng["start"], rng["end"]) if rng.get("start") and rng.get("end") else "",
                "name_servers": self.whois.get("name_servers") or "",
                "domain": self.whois_domain or "",
                # True / False, or "" when a too-large answer proved nothing about the record.
                "found": "" if self.found is None else self.found,
                "too_large": self.too_large,
                "checked_at": now,
            })
            if self.too_large:
                # Only what arrived; apply_to_entity keeps the earlier values of the rest.
                props = {k: v for k, v in props.items() if v not in ("", None) or k == "found"}
            if self.notes:
                props["notes"] = "; ".join(self.notes)
            return {
                self.prefix + k: ", ".join(map(str, v)) if isinstance(v, list) else str(v) for k, v in props.items()
            }
        props = {
            "score": "" if self.score.value is None else self.score.value,
            "score_source": self.score.source,
            "score_note": self.score.note or "",
            "classification": self.score.classification,
            "is_suspicious": self.is_suspicious,
            # The threshold the verdict used, and whether the value was looked up at all ("not
            # looked up" is not "not found").
            "threshold": self.threshold,
            "looked_up": self.queried,
        }
        if self.action == ACTION_SCORE:
            props["scored_at"] = now
        else:
            props.update({
                "found": self.found,
                "collections": ", ".join(self.collections),
                "portal_link": self.portal_link or "",
            })
            for key in (
                "malware",
                "threats",
                "threat_actors",
                "first_seen",
                "last_seen",
                "tlp",
                "title",
                "epss",
                "has_exploit",
            ):
                if self.context.get(key) not in (None, "", []):
                    props[key] = self.context[key]
            props["enriched_at"] = now
        if self.notes:
            props["notes"] = "; ".join(self.notes)
        return {self.prefix + k: ", ".join(v) if isinstance(v, list) else str(v) for k, v in props.items()}

    def insight(self) -> str | None:
        """This entity's insight text, or ``None`` when it gets none (every entity the action looked up
        gets one, whatever the outcome; one builder for every action). Fixed words plus the entity's own value
        and what the action wrote as properties; never a record body."""
        if not self.queried:
            return None
        label = f"{KIND_LABELS.get(self.kind, self.kind)} {self.value}"
        if self.action == ACTION_WHOIS:
            return self._whois_insight(label)
        score = self.score
        if score.source == SOURCE_UNAVAILABLE:
            if self.scoring_refused in (403, 404) and not self.scoring_transient:
                return None  # a whole-route refusal: said once in the output message, not N times
            return f"Group-IB TI could not score {label}: {(score.note or 'no answer').rstrip('.')}."
        if score.value is not None:
            if score.value == 0:
                return f"Group-IB TI: {label} has risk score 0/100 (Unknown: no data, not benign)."
            host = f", score of its host {self.host}" if self.host else ""
            side = "at or above" if self.is_suspicious else "below"
            first = (
                f"Group-IB TI: {label} has risk score {score.value}/100 ({score.classification}, source: "
                f"{score.source}{host}) - "
                f"{side} the threshold of {self.threshold}."
            )
            return " ".join([first, *self._context_sentences()])[:INSIGHT_CAP]
        if self.found:
            if self.action == ACTION_IOC:
                first = f"Group-IB TI: {label} is in {IOC_COLLECTION} without a risk score - treat as alert-only."
            else:
                first = f"Group-IB TI: {label} is in Group-IB TI without a risk score."
            return " ".join([first, *self._context_sentences()])[:INSIGHT_CAP]
        return "Group-IB TI: " + NOT_FOUND_INSIGHT[self.action].format(label=label)

    def _context_sentences(self) -> list[str]:
        """The trailing context of a "found" insight."""
        parts = []
        any_id = any_link = False
        if self.collections:
            seen = []
            for c, n in self.collections.items():
                shown = []
                for rid, raw_link in self.record_refs.get(c, [])[:INSIGHT_IDS]:
                    link = _safe_link(raw_link, self.link_hosts)
                    any_link = any_link or bool(link)
                    shown.append(f"{rid} ({link})" if link else rid)
                any_id = any_id or bool(shown)
                more = n - len(shown)  # ids that are not plain tokens are counted here, never shown
                listing = f": {', '.join(shown)}{f' and {more} more' if more > 0 else ''}" if shown else ""
                seen.append(f"{c} ({n} record{'s' if n != 1 else ''}{listing})")
            parts.append("Seen in " + ", ".join(seen) + ".")
        if any_id:
            parts.append(GET_RECORD_SENTENCE)
        for label, key in (
            ("Malware", "malware"),
            ("Threats", "threats"),
            ("Threat actors", "threat_actors"),
            ("Title", "title"),
        ):
            if self.context.get(key):
                value = self.context[key]
                parts.append(f"{label}: {', '.join(value) if isinstance(value, list) else value}.")
        if self.context.get("last_seen"):
            parts.append(f"Last seen: {self.context['last_seen']}.")
        if self.portal_link and not any_link:  # the records' own links already follow their ids
            parts.append(f"Portal: {self.portal_link}")
        return parts

    def _whois_insight(self, label: str) -> str:
        """The current record's essentials; missing fields left out, never printed as ``None``."""
        if self.whois_domain and self.whois_domain != self.value:
            label += f" (looked up {self.whois_domain})"
        w = self.whois
        details: list[str] = []
        if self.kind == KIND_IP:
            ident = ", ".join(str(w[k]) for k in ("asn", "country", "netname") if w.get(k))
            if w.get("provider"):
                ident = f"{ident} ({w['provider']})" if ident else f"provider {w['provider']}"
            if ident:
                details.append(ident)
            rng = w.get("range") if isinstance(w.get("range"), dict) else {}
            if rng.get("start") and rng.get("end"):
                details.append(f"range {rng['start']} - {rng['end']}")
        else:
            for name, key in (
                ("registrar", "registrar"),
                ("created", "created"),
                ("updated", "updated"),
                ("expires", "expires"),
            ):
                if w.get(key):
                    details.append(f"{name} {w[key]}")
            servers = w.get("name_servers")
            if servers:
                details.append(
                    "name servers " + (", ".join(map(str, servers)) if isinstance(servers, list) else str(servers))
                )
        if self.too_large:
            tail = next((n for n in self.notes if n.startswith(WHOIS_TOO_LARGE_START)), WHOIS_TOO_LARGE_START).rstrip(
                "."
            )
            return (
                f"Group-IB TI WHOIS: {label} - " + "; ".join([*([", ".join(details)] if details else []), tail]) + "."
            )
        if not self.found or not details:
            return f"Group-IB TI WHOIS: no WHOIS record for {label}."
        return f"Group-IB TI WHOIS: {label} - {', '.join(details)}."


# The "not found" sentence per scored action ({label} = "<kind> <value>").
NOT_FOUND_INSIGHT: dict[str, str] = {
    "ioc": "{label} was not found in " + "ioc/primary.",
    "score": "{label} has no Group-IB TI risk score.",
    "email": "{label} - no compromised record carries this address.",
    "cve": "{label} was not found in osi/vulnerability.",
}
WHOIS_TOO_LARGE_START = "WHOIS record too large"


# -- time budget -----------------------------------------------------------------------------


def action_deadline(siemplify: Any) -> float | None:
    """A ``time.monotonic()`` value after which no further entity is started; ``None`` without a
    platform deadline (local runs). ``TIME_BUDGET_FRACTION`` of what is left is spent on lookups,
    the rest on write-back and the result."""
    deadline_ms = getattr(siemplify, "execution_deadline_unix_time_ms", 0) or 0
    if not isinstance(deadline_ms, (int, float)) or deadline_ms <= 0:
        return None
    remaining = max(0.0, deadline_ms / 1000 - time.time())
    return _clock() + remaining * TIME_BUDGET_FRACTION


def _time_is_up(deadline: float | None, index: int) -> bool:
    """The first entity is always processed; afterwards the budget decides."""
    return deadline is not None and index > 0 and _clock() >= deadline


def _slice(deadline: float | None, entities_left: int) -> float | None:
    """This entity's share of what is left of the budget, so one slow entity cannot starve the rest."""
    if deadline is None:
        return None
    now = _clock()
    return now + max(0.0, deadline - now) / max(1, entities_left)


# -- lookups --------------------------------------------------------------------------------


@dataclass(slots=True)
class Pull:
    records: list[Any]
    truncated: (
        bool  # the paging stopped (deadline, or a refused page) before the feed was exhausted or the bound reached
    )
    pages: int
    refused: int | None = (
        # HTTP status of a tolerated refusal that ended the paging (0 = no status: a dropped connection); 0 pages =
        # never searched
        None
    )
    refused_why: str | None = None  # how that refusal reads in a note: "answered HTTP 403 (…)" / "did not answer (…)"
    capped: bool = False  # a filtered pull read FILTERED_PAGE_CAP_PAGES pages and stopped there
    exhausted: bool = True  # the feed's answer was read to its end (False: "N+" - pages remain)


def _record_key(record: Any) -> str | None:
    """A record's ``id`` as a hashable key (breacheddb carries a list of ids); ``None`` without one."""
    if not isinstance(record, dict) or record.get("id") in (None, "", [], {}):
        return None
    record_id = record["id"]
    return record_id if isinstance(record_id, str) else json.dumps(record_id, sort_keys=True, default=str)


def _pull(
    poller: Any,
    collection: str,
    query: str,
    max_records: int,
    *,
    mask: bool,
    keep: Callable[[Any], bool] | None = None,
    deadline: float | None = None,
    tolerate: Callable[[DrainInterrupted], str | None] | None = None,
    observe: Callable[[list[Any], Any], None] | None = None,
) -> Pull:
    """Bounded records for ``query`` on ``collection``, masked when ``mask`` (the switch) is on.

    ``keep`` filters the raw records before masking and before the bound counts them; a filtered
    pull pages at the feed's cap (see ``FILTERED_PAGE_CAP``), an exact lookup at ``max_records``.
    ``deadline`` stops paging on a page boundary; ``truncated`` is then True unless the feed had
    already been exhausted (the generator ended, a page came back short, or the terminal empty page
    was seen) or the bound was reached. ``tolerate`` decides whether a failed drain ends the paging
    instead of raising: it returns how the refusal reads (``Pull.refused_why``; the pages already
    read are kept) or ``None`` to re-raise.
    """
    page_size = (
        min(
            FEED_LIMITS.get(collection, FILTERED_PAGE_CAP),
            FILTERED_PAGE_CAP,
            FILTERED_PAGE_SIZES.get(collection, FILTERED_PAGE_CAP),
        )
        if keep is not None
        else max_records
    )
    if keep is not None and collection in PAGE_AT_MAX_RECORDS:
        page_size = min(page_size, max_records)
    state = {"pages": 0, "exhausted": False, "capped": False, "whole": False, "last_whole": False}
    seen_ids: set[str] = set()
    # A `q=` on attacks/ddos without the parameter searches the global feed - scope it (never 0).
    walk = create_update_walk(
        poller, collection, query=query, limit=page_size, apply_hunting_rules=collection in EXPLICITLY_SCOPED
    )
    tied = is_tie_safe(collection)

    def is_short(count: int) -> bool:
        """A short page - "fewer records than asked for" - is measured against the size the library actually sent (it
        cuts a
        limit to its own table: tor_node, vpn and deface go out at 100). On a tie-safe collection only the first page
        can be judged: later pages have the records already delivered at the boundary dropped, so a full page can look
        short - there the walk's own end says the feed is exhausted."""
        sent = walk.page_size if isinstance(walk.page_size, int) and not isinstance(walk.page_size, bool) else page_size
        if tied and state["pages"] > 1:
            return False
        return count < min(page_size, sent)

    def extract(portion: Any) -> list[Any]:
        items = raw_items(portion)
        state["pages"] += 1
        state["last_whole"] = False
        if is_short(len(items)):
            state["exhausted"] = True
            # A short page is the whole answer only when its own top-level `count` is absent or not above its rows.
            count = (getattr(portion, "raw_dict", None) or {}).get("count")
            state["whole"] = not (isinstance(count, int) and not isinstance(count, bool) and count > len(items))
            state["last_whole"] = state["whole"]  # of this page, where "whole" is of any page so far
        if keep is not None:
            items = [r for r in items if keep(r)]
        # Pages can overlap (darkweb/forums advances by the minimum item cursor): one record, once.
        fresh = []
        for record in items:
            key = _record_key(record)
            if key is not None:
                if key in seen_ids:
                    continue
                seen_ids.add(key)
            fresh.append(record)
        if observe is not None:
            # Every matching record read, before the Max records bound - and the page's own `count`.
            observe(fresh, (getattr(portion, "raw_dict", None) or {}).get("count"))
        # Strings capped by size, not masked: the start of a value is kept with a marker - except on the
        # report feeds, whose bodies arrive whole.
        return [
            cap_record(bound_lists(mask_record(r, collection) if mask else r, LIST_BOUND), collection) for r in fresh
        ]

    def tracked(pages: Any) -> Iterator[Any]:
        for portion in pages:
            yield portion
            if collection in PAGE_AT_MAX_RECORDS and state["whole"]:
                return  # a short page on breacheddb is the whole answer - no terminal-page request (48-60 s cold)
            if keep is not None and state["pages"] >= FILTERED_PAGE_CAP_PAGES:
                state["capped"] = True  # a filtered pull stops here whatever the deadline
                return
        if walk_stalled(walk) and not state["last_whole"]:
            # The library ended the walk on a page whose cursor cannot move (3.2.1 kept requesting it until
            # the page cap). The pages are kept, the answer is not complete: never "read to its end", never "not found"
            # -
            # unless that last page was itself the whole answer (shorter than the size sent, its `count` not
            # above its rows) - `ioc/primary` searched by a hash answers its one record with `seqUpdate` 0.
            raise UnexpectedResponseError(WALK_STALLED.format(collection), transport="stalled")
        state["exhausted"] = True  # the walk ran to its end

    refused, refused_why = None, None
    try:
        records, _ = drain(tracked(walk), extract, max_records=max_records, deadline=deadline)
    except DrainInterrupted as exc:
        if exc.transport == "stalled":
            state["exhausted"] = False  # whatever a short page said before
        why = tolerate(exc) if tolerate is not None else None
        if why is None:
            raise
        records, refused, refused_why = (
            exc.records,
            exc.status or 0,
            why,
        )  # already filtered, deduplicated, bounded (and masked when the switch is on) by `extract`
    stopped_early = refused_why is not None or state["capped"] or (deadline is not None and _clock() >= deadline)
    truncated = not state["exhausted"] and len(records) < max_records and stopped_early
    return Pull(
        records[:max_records],
        truncated,
        state["pages"],
        refused,
        refused_why,
        capped=state["capped"],
        exhausted=state["exhausted"],
    )


def _token_matcher(value: str) -> Callable[[Any], bool]:
    """A predicate: does ``value`` occur, as a whole token, in any string inside a record?

    Whole means on token boundaries, case-insensitively: ``smith@corp.example`` is not in
    ``john.smith@corp.example`` nor in ``smith@corp.example.test``; ``198.51.100.2`` is not in
    ``198.51.100.20``; ``bad.example`` is not in ``sub.bad.example`` - those are other records. A value
    holding a colon (an IPv6 address) is bounded by colons too - ``2001:db8::1`` is not in
    ``fe80:2001:db8::1`` - while a colon-free value keeps matching before a port (``host.example:8080``).
    """
    colon = ":" if ":" in value else ""
    pattern = re.compile(rf"(?<![a-z0-9._%+{colon}-])" + re.escape(value.lower()) + rf"(?![a-z0-9{colon}-]|\.[a-z0-9])")

    def contains(node: Any) -> bool:
        if isinstance(node, str):
            return pattern.search(node.lower()) is not None
        if isinstance(node, dict):
            return any(contains(v) for v in node.values())
        if isinstance(node, list):
            return any(contains(v) for v in node)
        return False

    return contains


def _names(record: dict[str, Any], key: str) -> list[str]:
    return [str(x.get("name")) for x in (record.get(key) or []) if isinstance(x, dict) and x.get("name")]


def _earliest(*values: Any) -> str | None:
    return min((v for v in values if isinstance(v, str) and v), default=None)


def _latest(*values: Any) -> str | None:
    return max((v for v in values if isinstance(v, str) and v), default=None)


def _ioc_context(records: list[Any]) -> dict[str, Any]:
    malware, threats, actors, tags = [], [], [], []
    first, last, tlp = None, None, None
    for record in records:
        if not isinstance(record, dict):
            continue
        malware += _names(record, "malwareList")
        threats += [
            str(x.get("name") or x.get("title")) for x in (record.get("threatList") or []) if isinstance(x, dict)
        ]
        actors += _names(record, "threatActorList")
        if isinstance(record.get("tags"), list):
            tags += [str(t) for t in record["tags"] if isinstance(t, (str, int)) and not isinstance(t, bool)]
        first = _earliest(first, record.get("dateFirstSeen"))
        last = _latest(last, record.get("dateLastSeen"))
        tlp = tlp or get_path(record, "evaluation.TLP") or get_path(record, "evaluation.tlp")
    uniq = lambda xs: sorted(set(x for x in xs if x and x != "None"))  # noqa: E731
    return {
        "malware": uniq(malware),
        "threats": uniq(threats),
        "threat_actors": uniq(actors),
        "tags": uniq(tags),
        "first_seen": first,
        "last_seen": last,
        "tlp": tlp,
    }


def _element_score(records: list[Any], key: str, value: str) -> int | None:
    """Highest ``riskScore`` of the ``key[]`` elements equal to ``value`` (case-insensitive)."""
    best = None
    for record in records:
        for element in (record.get(key) or []) if isinstance(record, dict) else []:
            if isinstance(element, dict) and str(element.get(key, "")).lower() == value.lower():
                score = element.get("riskScore")
                if isinstance(score, int) and not isinstance(score, bool):
                    best = score if best is None else max(best, score)
    return best


def _hash_score(records: list[Any], value: str) -> int | None:
    best = None
    for record in records:
        hashes = record.get("hash") if isinstance(record, dict) and isinstance(record.get("hash"), dict) else {}
        if any(str(hashes.get(k, "")).lower() == value for k in HASH_KEYS):
            score = record.get("riskScore")
            if isinstance(score, int) and not isinstance(score, bool):
                best = score if best is None else max(best, score)
    return best


def _portal_link(records: list[Any]) -> str | None:
    for record in records:
        if isinstance(record, dict) and isinstance(record.get("portalLink"), str) and record["portalLink"]:
            return record["portalLink"]
    return None


def _enrich_iocs(poller: Any, items: list[Enrichment], max_records: int, deadline: float | None) -> None:
    """``Enrich IoC``: one ``ioc/primary`` lookup per entity, the feed's riskScore as the score."""
    for index, item in enumerate(items):
        if _time_is_up(deadline, index):
            break
        reason = _unsupported_reason(item.kind, item.value)
        if reason:
            item.score = Score(None, SOURCE_NONE, reason)
            item.notes.append(f"ioc/primary not queried: {reason}")
            item.done = True
            continue
        item.queried = True  # looked up - it gets an insight whatever the outcome
        # A failure here propagates: the entities before this one are done and get written.
        # Indicator records: no masking surface, no switch.
        records = _pull(poller, IOC_COLLECTION, f'"{item.value}"', max_records, mask=False, deadline=deadline).records
        if records:
            item.found = True
            item.collections[IOC_COLLECTION] = len(records)
            item.records[IOC_COLLECTION] = records
            item.context = _ioc_context(records)
            item.portal_link = _portal_link(records)
        feed = (
            _hash_score(records, item.value)
            if item.kind == KIND_HASH
            else _element_score(records, item.kind, item.value)
        )
        if feed is not None:
            item.score = Score(feed, SOURCE_FEED, "riskScore carried by the ioc/primary record")
        elif item.found:
            item.notes.append("found in ioc/primary without a risk score: treat as alert-only")
        item.done = True


# -- scoring --------------------------------------------------------------------------------


@dataclass(slots=True)
class ApiScores:
    scores: dict[str, Score] = field(default_factory=dict)
    unanswered: dict[str, int] = field(default_factory=dict)  # value -> tolerated HTTP status of its batch
    answered: bool = False  # at least one batch got a 2xx: the key and the API URL are proven for this run
    transient: set[str] = field(
        default_factory=set
    )  # values refused *after* this route had answered: not a grant/URL problem
    sent: set[str] = field(default_factory=set)  # values put in a batch ("looked up"; IPv6/private are never sent)


def _api_scores(
    siemplify: Any, scorer: Any, poller: Any, values: list[str], route: str, unsupported: Callable[[str], str | None]
) -> ApiScores:
    """``scorer`` over ``values``, one batch of ``SCORING_BATCH_SIZE`` at a time so a bad batch costs
    only its own answers. A per-route 403/404 (permanent: the remaining batches are not sent) or a
    400 for one batch (one value the server cannot parse) becomes a note on the batch's values
    instead of failing the run; those values are listed in ``unanswered``. Values ``unsupported``
    names a reason for are never sent and keep that reason. Anything else propagates."""
    result = ApiScores()
    sendable = []
    for value in dict.fromkeys(values):
        reason = unsupported(value)
        if reason:
            result.scores[value] = Score(None, SOURCE_NONE, reason)
        else:
            sendable.append(value)
    result.sent = set(sendable)
    remaining = list(batches(sendable))
    while remaining:
        batch = remaining.pop(0)
        try:
            answers = scorer(poller, batch)
            result.scores.update(answers)
            result.answered = True
            # A present-but-malformed entry (API drift) is "unavailable" with a note; say so in the log once per shape.
            for note in sorted({s.note for s in answers.values() if s.source == SOURCE_UNAVAILABLE and s.note}):
                siemplify.LOGGER.warn(note)
            continue
        except NotFoundException:
            status = 404
            why = (
                "refused after an earlier batch of this route answered: a proxy or transient error; re-run to confirm"
                if result.answered
                else "the route does not exist at this API URL"
            )
        except Exception as exc:  # noqa: BLE001 - classified, re-raised unless tolerated
            failure = classify(exc)
            if failure is None or failure.status not in TOLERATED_SCORING_STATUSES:
                raise
            status = failure.status
            if status == 400:
                why = "the server rejected the batch: one value it cannot parse"
            elif result.answered:
                why = "refused after an earlier batch of this route answered: a transient refusal; re-run to confirm"
            else:
                why = "the route is not granted to this account"
        affected = [batch] if status == 400 else [batch] + remaining
        if status != 400:
            remaining = []
        note = (
            f"{route} answered HTTP {status} ({why}); no API score for {'this batch' if status == 400 else 'this run'}"
        )
        siemplify.LOGGER.warn(note)
        for value in (v for b in affected for v in b):
            result.scores[value] = Score(None, SOURCE_UNAVAILABLE, note)  # an error, distinguishable from "no data"
            result.unanswered[value] = status
            if status != 400 and result.answered:
                result.transient.add(value)  # the route had answered: not a grant/URL problem
    return result


def _score_entities(siemplify: Any, poller: Any, items: list[Enrichment]) -> None:
    """``Get Risk Score``: ``scoring/ip`` for the IPs, ``scoring/domain`` for the domains and the URL
    hosts; one POST per 50 values. A value the API cannot score keeps its reason and is written; an
    entity whose batch the server rejected (400) stays pending - its answer is unknown."""
    for item in items:
        if item.kind == KIND_URL:
            # The host as `detect` sends a Domain entity (lower-case, `xn--`): one scoring key per name, whichever
            # entity carries it. A host the IDNA codec cannot round-trip is not sent.
            item.host = _url_host_ascii(item.value)
    ips = [i.value for i in items if i.kind == KIND_IP]
    names = [i.value for i in items if i.kind == KIND_DOMAIN] + [
        i.host
        for i in items
        if i.kind == KIND_URL and i.host and not validators.ipv4(i.host) and not validators.ipv6(i.host)
    ]
    by_ip = _api_scores(siemplify, score_ips, poller, ips, "scoring/ip", unsupported_ip_reason) if ips else ApiScores()
    by_name = (
        _api_scores(siemplify, score_domains, poller, names, "scoring/domain", unsupported_domain_reason)
        if names
        else ApiScores()
    )

    # A 403/404 is tolerated as "this route is not granted / not there" only once another request in
    # the same run answered 200 and so proved the key and the API URL. With every request refused,
    # nothing did: such a 403 is usually a stale key (or the IP allow-list),
    # and writing "unavailable" over last week's verdicts on a green run would hide it. Fail instead.
    statuses = (*by_ip.unanswered.values(), *by_name.unanswered.values())
    refused = sorted({s for s in statuses if s in (403, 404)})
    if refused and not (by_ip.answered or by_name.answered):
        # Entities, not values: a hostname and the URLs on that host share one scoring value.
        rejected = sum(
            1
            for i in items
            if (by_ip if i.kind == KIND_IP else by_name).unanswered.get(i.host if i.kind == KIND_URL else i.value)
            == 400
        )
        raise IntegrationError(
            "No scoring request succeeded: every scoring request was refused (HTTP {}){}. Check API login, API key and "
            "the "
            "account's IP allow-list; whether scoring/ip and scoring/domain are granted to the account (Ping lists the "
            "granted "
            "collections); and the API URL (it must end with /api/v2/). Nothing was written.".format(
                ", ".join(str(s) for s in refused),
                f" - except {rejected} entit{'y whose' if rejected == 1 else 'ies whose'} batch answered HTTP 400 (one "
                f"value the server cannot parse)"
                if rejected
                else "",
            ),
            status=refused[0],
        )

    for item in items:
        if item.kind == KIND_IP:
            score, status = by_ip.scores[item.value], by_ip.unanswered.get(item.value)
        elif item.kind == KIND_DOMAIN:
            score, status = by_name.scores[item.value], by_name.unanswered.get(item.value)
        elif not item.host and url_host(item.value):
            score, status = (
                Score(
                    None,
                    SOURCE_NONE,
                    "the URL's host cannot be sent as itself: the IDNA codec does not round-trip it (it would score "
                    "another name)",
                ),
                None,
            )
        elif not item.host:
            score, status = Score(None, SOURCE_NONE, "the URL has no host to score"), None
        elif validators.ipv4(item.host) or validators.ipv6(item.host):
            score, status = (
                Score(None, SOURCE_NONE, "the URL's host is an IP address: scoring/domain does not score it"),
                None,
            )
        else:
            score, status = by_name.scores[item.host], by_name.unanswered.get(item.host)
            if score.value is not None:
                score = Score(score.value, score.source, f"scoring/domain for the URL's host {item.host}")
        if status == 400:
            # Unknown, not Unknown-as-a-verdict: a 400 is a per-batch condition and writing "no
            # score" would replace an earlier real verdict. The entity goes to summary.pending.
            route = "scoring/ip" if item.kind == KIND_IP else "scoring/domain"
            item.pending_reason = f"{route} answered HTTP 400 for its batch"
            item.notes.append(score.note or "")
            continue
        item.score = score
        item.scoring_refused = status
        key = item.host if item.kind == KIND_URL else item.value
        source = by_ip if item.kind == KIND_IP else by_name
        item.scoring_transient = key in source.transient
        item.queried = bool(key) and key in source.sent  # sent in a batch (a refused batch counts)
        item.done = True


# -- the search actions: /search, then one tolerant pull per collection ------------------------


def _is_cold_query_failure(failure: Any) -> bool:
    """A first-page HTTP 400 - what a cold Group-IB query answers before the gateway caches it (often
    with an empty body), or a value the feed cannot parse - is retried (once; on breacheddb up to
    ``BREACHED_ATTEMPTS`` attempts in all). Nothing else is: a timeout or a dropped
    connection has already been through urllib3's retries, bounded by the entity's deadline."""
    return failure is not None and failure.status == 400


# How a pull whose paging the library stopped reads in a note - fixed words.
STALLED_WHY = "stopped paging (the feed's cursor did not advance)"


@dataclass(slots=True)
class NotRead:
    """A collection whose pull read nothing: the note as it was always worded, and the bare reason (``why``) the
    note quotes when ``/search`` counted the collection."""

    note: str
    why: str


def _counted_note(slug: str, count: int, why: str) -> str:
    """A collection ``/search`` counted (exactly) that could not be read - the count is a number from the API,
    never a value."""
    return (
        f"{slug}: Group-IB /search reports {count} record(s) for this value; none could be read "
        f"({why}){NOT_SEARCHED} - re-run"
    )


def _per_collection_refusal(exc: DrainInterrupted) -> str | None:
    """How a failed pull reads when it is *this collection's* condition after ``/search`` answered on
    the same URL with the same key; ``None`` when it is the run's (401, 429, a timeout, TLS, a wrong
    shape, a first-page 400 - which the caller retries) and must propagate."""
    if exc.status == 403:
        return f"answered HTTP 403 ({REFUSED_WHY})"
    if exc.status == 400:
        return f"answered HTTP 400 ({COLD_QUERY_WHY})" if exc.portions >= 1 else None
    if exc.status is not None and exc.status >= 500:
        return f"did not answer (HTTP {exc.status} after the SDK's retries)"
    if exc.transport == "deadline":
        # The request was stopped at the entity's slice (by the library's time budget) - this collection's time budget.
        return "did not answer within the time budget"
    if exc.transport == "stalled":
        return STALLED_WHY  # the library ended the walk on a cursor that cannot move
    if exc.transport == "connect":
        return "did not answer (connection failed)"  # urllib3's Retry does not cover a close while the body is read
    if exc.transport == "too_large":
        # core.transport's byte cap: this route's answer was larger than the integration reads.
        cap = getattr(exc.error, "cap_bytes", 0) // (1024 * 1024)
        if getattr(exc.error, "reason", "size") == "deadline":
            return "did not answer within the time budget (the response was still arriving)"
        return f"answered more than the {cap} MiB safety cap (the response was not read)"
    return None


def _pull_tolerant(
    siemplify: Any,
    poller: Any,
    slug: str,
    query: str,
    max_records: int,
    *,
    mask: bool,
    keep: Any,
    deadline: float | None,
    observe: Callable[[list[Any], Any], None] | None = None,
) -> Pull | NotRead:
    """One collection's pull for a search action: per-collection refusals end the paging with the
    pages read kept (``Pull.refused``), a 404 and a repeated first-page 400 become the note explaining
    why the collection was not searched (``NotRead``), a first-page 400 is retried while the entity's
    budget lasts - once, or on breacheddb up to ``BREACHED_ATTEMPTS`` attempts in all, each one (the first
    included) started only with ``BREACHED_ATTEMPT_SECONDS`` left in the slice.
    Everything else propagates. Each attempt is logged with its number and seconds."""

    def attempt() -> Pull:
        return _pull(
            poller,
            slug,
            query,
            max_records,
            mask=mask,
            keep=keep,
            deadline=deadline,
            tolerate=_per_collection_refusal,
            observe=observe,
        )

    breached = slug == BREACHED_COLLECTION
    attempts = BREACHED_ATTEMPTS if breached else 2
    for number in range(1, attempts + 1):
        left = None if deadline is None else deadline - _clock()
        if number > 1 and left is not None and left <= 0:
            why = f"answered HTTP 400 ({COLD_QUERY_WHY}; not retried: the time budget is spent)"
            return NotRead(f"{slug} {why}{NOT_SEARCHED} - re-run", why)
        if breached and left is not None and left < BREACHED_ATTEMPT_SECONDS:
            if number == 1:
                return NotRead(f"{slug}: {BREACHED_NOT_STARTED}", BREACHED_NOT_STARTED)
            why = (
                f"answered HTTP 400 ({COLD_QUERY_WHY}; not retried: less than one attempt's time (65 s) left in this "
                f"entity's time budget)"
            )
            return NotRead(f"{slug} {why}{NOT_SEARCHED} - re-run", why)
        siemplify.LOGGER.info("{}: started (attempt {})".format(slug, number))
        started = _clock()
        try:
            pull = attempt()
        except NotFoundException:
            why = f"answered HTTP 404 ({NOT_AVAILABLE_WHY})"
            return NotRead(f"{slug} {why}{NOT_SEARCHED}", why)
        except Exception as exc:  # noqa: BLE001 - only a first-page 400 is retried, everything else propagates
            if not _is_cold_query_failure(classify(exc)):
                raise
            siemplify.LOGGER.info(
                "{} answered HTTP 400 ({}) on attempt {} of {} after {:.1f} s".format(
                    slug, COLD_QUERY_WHY, number, attempts, _clock() - started
                )
            )
            continue
        siemplify.LOGGER.info(
            "{}: {} page(s), {} kept in {:.1f} s".format(slug, pull.pages, len(pull.records), _clock() - started)
        )
        return pull
    why = f"answered HTTP 400 {_ATTEMPT_WORDS.get(attempts, f'{attempts} times')} ({COLD_QUERY_WHY})"
    return NotRead(f"{slug} {why}{NOT_SEARCHED} - re-run once; if it repeats, the value is the cause", why)


def _quoted(value: str) -> str:
    return f'"{value}"'


def _search_queries(kind: str, value: str) -> list[str]:
    """The ``/search`` queries for an entity's value, in order. A bare ``q`` holding a colon reads as
    ``<field>:<term>``: ``/search`` answers ``null`` for a URL with a path or an IPv6,
    so such a value is sent quoted. A URL is also searched by its host: ``/search`` names
    ``attacks/phishing_group`` for the host only (``phishing[].url`` is not searchable), and a URL without
    a path matched there as its host, as a word."""
    queries = [_quoted(value) if ":" in value else value]
    if kind == KIND_URL:
        host = _host_query(value)
        if host and host not in queries:
            queries.append(host)
    return queries


def _host_query(url: str) -> str | None:
    """A URL's host as a ``q`` value: quoted when it is an IPv6 literal (a colon value like any other), punycode
    when it is an IDN."""
    host = _url_host_ascii(url)
    if host and ":" in host:
        return _quoted(host)
    return host


def _query_form(slug: str, kind: str, value: str, search_tag: str | None) -> str:
    """The ``q`` sent to one collection: ``Search tag`` wins; ``ioc/primary`` is always quoted (the bare
    form tokenises); ``attacks/phishing_group`` gets a URL's host (see
    ``PHISHING_GROUP``); a value holding a colon is quoted (bare it is field syntax: 400 on
    ``malware/cnc``, ``hi/threat``, ``apt/threat``, ``attacks/phishing_kit`` and ``suspicious_ip/*``, 500 on
    ``darkweb/forums``, a silent 0 on ``osi/git_repository``); everything else bare."""
    if search_tag:
        return f"{search_tag}:{value}"
    if slug == IOC_COLLECTION:
        return _quoted(value)
    if slug == PHISHING_GROUP and kind == KIND_URL:
        return _host_query(value) or (_quoted(value) if ":" in value else value)
    if ":" in value:
        return _quoted(value)
    return value


def _search_hits(
    siemplify: Any, poller: Any, item: Enrichment, query: str, *, position: tuple[int, int]
) -> tuple[list[Any], float] | None:
    """``/search`` for ``query`` (the entity's value, or one of its forms): ``(hits, seconds)`` - the hit list (``[]``
    for the documented ``null``) and how long the answer took (the caller reads an answer at or after
    ``SEARCH_DEADLINE_SUSPECT`` as the server's ~50 s cut) - or ``None`` when the server rejected the query (400) or the
    entity's deadline stopped the request: then the entity is pending, named without the server's text.
    Everything else propagates (a 404 is the API URL, 401/403 the credentials, a list without one usable hit a wrong
    shape - validate_response). Progress lines carry the entity's position, counts and seconds only."""
    siemplify.LOGGER.info("/search: started (entity {} of {})".format(*position))
    started = _clock()
    try:
        # Our own request, not the library's `global_search` - 3.4.0 folds a 204 and a 200 without a
        # body into "no hits", and a server hiccup would read as "not found". Here `validate_response` and `classify`
        # name every answer; only the documented JSON `null` is "no hits".
        hits = poller.send_request(endpoint="search", params={"q": query}) or []
    except Exception as exc:  # noqa: BLE001 - classified; a 400 and a deadline stop are per-entity
        failure = classify(exc)
        if failure is not None and failure.transport == "deadline":
            why = SEARCH_DEADLINE_WHY
        elif failure is not None and failure.status == 400:
            why = SEARCH_400_WHY
        else:
            raise
        siemplify.LOGGER.warn(why)
        item.pending_reason = why
        item.notes.append(why)
        return None
    seconds = _clock() - started
    if seconds >= SEARCH_DEADLINE_SUSPECT:
        siemplify.LOGGER.info("/search: did not finish in {:.1f} s".format(seconds))
    else:
        siemplify.LOGGER.info("/search: {} collection(s) named in {:.1f} s".format(len(_named_hits(hits)), seconds))
    for hit in hits:
        if not isinstance(hit, dict) or not isinstance(hit.get("apiPath"), str):
            siemplify.LOGGER.info("Skipping a /search hit without a string apiPath")
    return hits, seconds


def _set_deadline(poller: Any, deadline: float | None) -> None:
    """The deadline every request's time budget and the capped read honour (core/transport.py) - the end of the entity's
    slice while its lookups run, the run's lookup deadline after the entity loop."""
    setter = getattr(poller, "set_deadline", None)
    if setter is not None:
        setter(deadline)


def _log_budget(siemplify: Any, slice_end: float | None) -> None:
    if slice_end is not None:
        siemplify.LOGGER.info("time budget: {:.0f} s left for this entity".format(max(0.0, slice_end - _clock())))


def _named_hits(hits: list[Any]) -> dict[str, int]:
    """The collections ``/search`` named (legacy slugs translated), in ``/search`` order, with the sum of
    their ``count`` (two legacy indexes of one collection merge into one entry)."""
    named: dict[str, int] = {}
    for hit in hits:
        if not isinstance(hit, dict) or not isinstance(hit.get("apiPath"), str):
            continue
        slug = SEARCH_SLUGS.get(hit["apiPath"], hit["apiPath"])
        count = hit.get("count")
        named[slug] = named.get(slug, 0) + (count if isinstance(count, int) and not isinstance(count, bool) else 0)
    return named


def _cheap_first(slugs: Iterable[str]) -> list[str]:
    return sorted(slugs, key=lambda s: PULL_LATE.get(s, 0))  # stable: /search order within a tier


# -- the Search TI insight --------

INSIGHT_IDS = 5  # ids shown per confirmed collection, then "and K more"
INSIGHT_CAP = 2000  # characters (the tenant's own limit is unmeasured)
INSIGHT_HOSTS = PORTAL_HOSTS  # the portal; the API URL's host is added per run
_SAFE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
GRANT_UNAVAILABLE = "other collections named by /search are not shown (grant list unavailable)"  # fail closed
NOT_CONFIRMED_PULLED = "pulled, no record carries the value whole"


def _reason_class(note: str) -> str:
    """The class of a "not searched" note, for the insight - fixed words only."""
    found = re.search(r"HTTP (\d{3})", note)
    if "page cap" in note:
        return "page cap"
    if "time budget" in note:
        return "time budget"
    if "safety cap" in note:
        return "size cap"
    if found:
        return f"HTTP {found.group(1)}"
    if "connection" in note:
        return "connection"
    return "not answered"


def _insight_id(record: Any) -> str:
    """The id an insight shows: a str or int id as text; a list id (compromised/breacheddb) its first element;
    "" otherwise."""
    rid = record.get("id") if isinstance(record, dict) else None
    if isinstance(rid, list) and rid:
        rid = rid[0]
    return str(rid) if isinstance(rid, (str, int)) and not isinstance(rid, bool) else ""


# -- what an insight may show of a record ----------------------------------------------------------------------

INSIGHT_TEXT_CAP = 120  # characters of one server string
INSIGHT_VALUES = 5  # distinct values of one field, then "and K more"
INSIGHT_REPORTS = 3  # reports shown per collection; the result's reports[] carries all of them
IOC_SEGMENT_CAP = 300  # characters reserved for the ioc/primary line
REPORT_FRAMING = " - Report ID "
GET_RECORD_SENTENCE = "Open a record with Get TI Record by ID (Collection + Record ID)."
GET_REPORT_SENTENCE = "Open a report with Get Report (Report collection + Report ID)."
# The report feeds an indicator can find: the display field that names the record.
REPORT_TITLE_FIELD: dict[str, str] = {"hi/threat": "title", "apt/threat": "title", "malware/malware": "name"}
# A suspicious_ip/* hit is a finding in plain words.
SUSPICIOUS_WORDS: dict[str, str] = {
    "suspicious_ip/scanner": "listed as a scanner",
    "suspicious_ip/tor_node": "listed as a Tor node",
    "suspicious_ip/open_proxy": "listed as an open proxy",
    "suspicious_ip/socks_proxy": "listed as a SOCKS proxy",
    "suspicious_ip/vpn": "listed as a VPN exit",
}
# The display fields per collection - (label, path, how): "names" = distinct short strings, "latest" / "earliest" =
# one date. Field names are the feed's own; a field of another type is left out (count and ids stay). No URL
# and no free-text field is ever listed here; hi/open_threats has none (a post's title is free text).
INSIGHT_FIELDS: dict[str, tuple[tuple[str, str, str], ...]] = {
    "malware/cnc": (("malware", "malwareList[].name", "names"), ("last seen", "dateLastSeen", "latest")),
    "suspicious_ip/scanner": (("last seen", "dateLastSeen", "latest"), ("categories", "categories[]", "names")),
    "suspicious_ip/tor_node": (("last seen", "dateLastSeen", "latest"),),
    "suspicious_ip/open_proxy": (("last seen", "dateLastSeen", "latest"),),
    "suspicious_ip/socks_proxy": (("last seen", "dateLastSeen", "latest"),),
    "suspicious_ip/vpn": (("last seen", "dateLastSeen", "latest"),),
    "attacks/ddos": (("began", "dateBegin", "latest"), ("protocol", "protocol", "names")),
    "attacks/deface": (("date", "date", "latest"),),
    PHISHING_GROUP: (("brand", "brand", "names"), ("detected", "date.detected", "latest")),
    "malware/config": (("malware", "malware.name", "names"),),
    "attacks/phishing_kit": (("first seen", "dateFirstSeen", "earliest"),),
}
_DROPPED_CHARACTERS = str.maketrans("", "", '<>&"`')
_ISO_DAY = re.compile(r"^\d{4}-\d{2}-\d{2}")


def _insight_text(value: Any) -> str:
    """A server string fit for an insight - control, bidi and zero-width characters stripped (a line break or a tab
    reads as a space), whitespace collapsed, ``< > & "`` and backticks dropped, at most ``INSIGHT_TEXT_CAP`` characters.
    A whole number is shown as text; anything else is ``""``."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return ""
    kept = []
    for ch in str(value):
        category = unicodedata.category(ch)
        if ch in "\t\n\r\v\f" or category in ("Zs", "Zl", "Zp"):
            kept.append(" ")
        elif category[0] != "C":  # Cc controls, Cf format (bidi, zero-width), Cs, Co, Cn
            kept.append(ch)
    return " ".join("".join(kept).translate(_DROPPED_CHARACTERS).split())[:INSIGHT_TEXT_CAP].strip()


def _field_values(record: Any, path: str) -> list[Any]:
    """The values at ``path`` of one record: dots descend into objects, ``[]`` spreads a list."""
    nodes = [record]
    for part in path.split("."):
        spread = part.endswith("[]")
        key = part[:-2] if spread else part
        found = []
        for node in nodes:
            value = node.get(key) if isinstance(node, dict) else None
            if spread:
                found.extend(value if isinstance(value, list) else [])
            elif value is not None:
                found.append(value)
        nodes = found
    return nodes


def _listing(values: list[str], limit: int = INSIGHT_VALUES) -> str:
    more = len(values) - limit
    return ", ".join(values[:limit]) + (f" and {more} more" if more > 0 else "")


def _distinct(values: Iterable[Any]) -> list[str]:
    return list(dict.fromkeys(text for text in (_insight_text(v) for v in values) if text))


def _days(values: Iterable[Any]) -> list[str]:
    """The ISO days among ``values`` (a date field of another shape is left out, never printed)."""
    return sorted(v[:10] for v in values if isinstance(v, str) and _ISO_DAY.match(v))


def _display_fields(slug: str, records: list[Any]) -> list[str]:
    """The display fields of one collection's segment, from the records kept."""
    shown = []
    for label, path, how in INSIGHT_FIELDS.get(slug, ()):
        values = [v for record in records for v in _field_values(record, path)]
        if how == "names":
            names = _distinct(values)
            if names:
                shown.append(f"{label}: {_listing(names, 3)}")
        else:
            days = _days(values)
            if days:
                shown.append(f"{label} {days[-1] if how == 'latest' else days[0]}")
    return shown


def _report_entry(slug: str, record: Any) -> dict[str, Any]:
    """One kept report record as the result's ``reports[]`` entry - what Get Report needs. The actor's
    collection follows ``isAPT`` (both actor routes answer any actor id)."""
    title = record.get(REPORT_TITLE_FIELD[slug]) if isinstance(record, dict) else None
    actor = record.get("threatActor") if isinstance(record, dict) else None
    entry: dict[str, Any] = {
        "collection": slug,
        "id": _insight_id(record),
        "title": title if isinstance(title, str) else "",
        "actor": None,
    }
    if isinstance(actor, dict) and isinstance(actor.get("name"), str) and actor["name"]:
        actor_id = actor.get("id")
        entry["actor"] = {
            "id": str(actor_id) if isinstance(actor_id, (str, int)) and not isinstance(actor_id, bool) else "",
            "name": actor["name"],
            "collection": "apt/threat_actor" if actor.get("isAPT") is True else "hi/threat_actor",
        }
    return entry


def _observe_ioc(item: Enrichment, records: list[Any], count: Any) -> None:
    """Fold what every matching ioc/primary record says into ``item.seen`` - before the Max records bound."""
    seen = item.seen.setdefault(
        IOC_COLLECTION,
        {
            "matches": 0,
            "count": None,
            "malware": [],
            "source": [],
            "threat": [],
            "actor": [],
            "tags": [],
            "first": [],
            "last": [],
            "risk": [],
            "urls": set(),
        },
    )
    if seen["count"] is None and isinstance(count, int) and not isinstance(count, bool):
        seen["count"] = count
    value = item.value.lower()
    for record in records:
        if not isinstance(record, dict):
            continue
        seen["matches"] += 1
        seen["malware"].extend(_field_values(record, "malwareList[].name"))
        seen["source"].extend(_field_values(record, "source"))
        seen["threat"].extend(_field_values(record, "threatList[].name"))
        seen["actor"].extend(_field_values(record, "threatActorList[].name"))
        seen["tags"].extend(v for v in _field_values(record, "tags[]") if isinstance(v, str))
        seen["first"].extend(_field_values(record, "dateFirstSeen"))
        seen["last"].extend(_field_values(record, "dateLastSeen"))
        scores = [record.get("riskScore")]
        for key in ("ip", "domain", "url"):
            for element in record.get(key) if isinstance(record.get(key), list) else []:
                if isinstance(element, dict) and str(element.get(key, "")).lower() == value:
                    scores.append(element.get("riskScore"))
        seen["risk"].extend(score for score in scores if isinstance(score, int) and not isinstance(score, bool))
        if item.kind == KIND_IP:
            seen["urls"].update(u for u in _field_values(record, "url[].url") if isinstance(u, str))


def _ioc_segment(item: Enrichment) -> str:
    """The collapsed ioc/primary line - findings, never ids. An IP shows the server's ``count`` (exact for
    an address); any other type the action's own whole-value count, ``N+`` while pages remain."""
    seen = item.seen.get(IOC_COLLECTION) or {}
    matches = seen.get("matches") or item.confirmed[IOC_COLLECTION][0]
    count = seen.get("count")
    if item.kind == KIND_IP and isinstance(count, int) and count >= matches:
        head = f"{count} record{'s' if count != 1 else ''}"
    else:
        head = (
            f"{matches}{'+' if IOC_COLLECTION in item.more else ''} "
            f"record{'s' if matches != 1 or IOC_COLLECTION in item.more else ''}"
        )
    parts = []
    for label, key in (
        ("malware", "malware"),
        ("source", "source"),
        ("threat", "threat"),
        ("actor", "actor"),
        ("tags", "tags"),
    ):
        names = _distinct(seen.get(key, ()))
        if names:
            parts.append(f"{label}: {_listing(names)}")
    first, last = _days(seen.get("first", ())), _days(seen.get("last", ()))
    if first and last:
        parts.append(f"seen {first[0]} to {last[-1]}")
    if seen.get("risk"):
        parts.append(f"risk score {max(seen['risk'])}")
    if seen.get("urls"):
        n = len(seen["urls"])
        parts.append(f"{n} URL{'s' if n != 1 else ''} on this IP")
    text = f"{IOC_COLLECTION}: {head}" + (" - " + "; ".join(parts) if parts else "")
    return text[:IOC_SEGMENT_CAP]


def _report_segment(item: Enrichment, slug: str, *, actor_ids: bool) -> tuple[str, bool]:
    """``<collection>: "<title>" - Report ID <id> (actor: ...)`` for up to ``INSIGHT_REPORTS`` reports;
    the second value says whether a Report ID is shown (then the Get Report sentence follows the segments)."""
    entries = [r for r in item.reports if r["collection"] == slug]
    shown = []
    for entry in entries:
        if len(shown) == INSIGHT_REPORTS:
            break
        if not _SAFE_ID.match(entry["id"]):
            continue  # an id that is not plain is counted, never shown
        # Cleaned first, so a hidden character cannot rebuild the framing afterwards.
        title = " ".join(_insight_text(entry["title"]).replace(REPORT_FRAMING.strip(), " ").split())
        text = (f'"{title}"{REPORT_FRAMING}' if title else "Report ID ") + entry["id"]
        actor = entry["actor"]
        name = _insight_text(actor["name"]) if actor else ""
        if name and actor_ids and _SAFE_ID.match(actor["id"]):
            text += f" (actor: {name}, Report ID {actor['id']} in {actor['collection']})"
        elif name:
            text += f" (actor: {name})"
        shown.append(text)
    total = max(len(entries), item.confirmed[slug][0])
    if not shown:
        return f"{slug}: {total} report{'s' if total != 1 else ''} (see the result)", False
    more = total - len(shown)
    return f"{slug}: " + ", ".join(shown) + (f" and {more} more" if more > 0 else ""), True


def search_insight(
    item: Enrichment, *, granted: set[str] | None, grant_failed: bool, hosts: frozenset[str]
) -> str | None:
    """The Search TI insight of one looked-up entity, or ``None`` (not looked up). After an incomplete
    ``/search`` - asked only with ``Also ask global search`` on - it ends with ``SEARCH_SLOW_SENTENCE``."""
    text = _search_insight_text(item, granted=granted, grant_failed=grant_failed, hosts=hosts)
    if text is None or item.search_incomplete is None:
        return text
    tail = f" {SEARCH_SLOW_SENTENCE}."
    return text[: INSIGHT_CAP - len(tail)] + tail


def _search_insight_text(
    item: Enrichment, *, granted: set[str] | None, grant_failed: bool, hosts: frozenset[str]
) -> str | None:
    if not item.queried:
        return None
    item.hide_unconfirmed_scoped()  # nothing is said about a scoped collection that kept no record
    label = f"{KIND_LABELS.get(item.kind, item.kind)} {item.value}"
    tail = "and {} more collections (see the result)"

    def generic_segment(slug: str) -> str:
        count, reached, entries = item.confirmed[slug]
        shown = [
            f"{rid} ({link})" if (link := _safe_link(lk, hosts)) else rid
            for rid, lk in entries
            if rid and _SAFE_ID.match(rid)
        ]
        if slug in item.partial:
            head = f"{count}+ records, partial: {item.partial[slug]}"  # refused part-way, page cap or budget
        elif reached:
            head = f"{count}+ records - Max records reached"
        else:
            head = f"{count} record{'s' if count != 1 else ''}"
        more = count - len(shown)  # ids failing _SAFE_ID are counted in "and K more"
        listing = ", ".join(shown) + (f" and {more} more" if more > 0 else "")
        fields = item.display.get(slug, [])
        if slug in SUSPICIOUS_WORDS:
            # The record's id is the address itself: no ids, the finding in plain words.
            return f"{slug}: " + ", ".join([SUSPICIOUS_WORDS[slug], *fields])
        host = _url_host_ascii(item.value) if item.kind == KIND_URL and slug == PHISHING_GROUP else None
        inner = "; ".join([*([f"by host {host}"] if host else []), head + (f": {listing}" if listing else ""), *fields])
        return f"{slug} ({inner})"

    def segments(actor_ids: bool) -> tuple[list[str], bool]:
        reports = [slug for slug in item.confirmed if slug in REPORT_TITLE_FIELD]
        suspicious = [slug for slug in item.confirmed if slug in SUSPICIOUS_WORDS]
        rest = [
            slug
            for slug in item.confirmed
            if slug not in REPORT_TITLE_FIELD and slug not in SUSPICIOUS_WORDS and slug != IOC_COLLECTION
        ]
        built, any_id = [], False
        for slug in reports:
            text, has_id = _report_segment(item, slug, actor_ids=actor_ids)
            built.append(text)
            any_id = any_id or has_id
        built.extend(generic_segment(slug) for slug in suspicious)
        if IOC_COLLECTION in item.confirmed:
            built.append(_ioc_segment(item))
        built.extend(generic_segment(slug) for slug in rest)
        return built, any_id

    named: list[str] = []
    for slug in item.search_counts:
        if slug in item.confirmed or slug in item.not_searched or item.via.get(slug) != VIA_SEARCH:
            continue
        if slug in item.pulled:
            named.append(f"{slug} ({NOT_CONFIRMED_PULLED})")
        elif slug in item.unpulled and granted is not None and slug in granted:
            named.append(f"{slug} ({item.unpulled[slug]})")
    hidden = grant_failed and any(slug in item.unpulled for slug in item.search_counts if slug not in item.confirmed)
    # A collection that refused the account (403) or is not at this API
    # (404) is left out of the insight - the result JSON keeps it, with its reason.
    unsearched = {
        slug: reason
        for slug, reason in item.not_searched.items()
        if slug not in item.confirmed and slug not in item.settled and reason not in ("HTTP 403", "HTTP 404")
    }
    budget = [slug for slug, reason in unsearched.items() if reason == "time budget"]
    not_searched = [f"{slug} ({reason})" for slug, reason in unsearched.items() if reason != "time budget"]

    extras = []
    if named:
        extras.append(" Also named by /search but not confirmed: " + "; ".join(named) + ".")
    if budget:
        extras.append(f" Not searched (time budget): {', '.join(budget)} - {BUDGET_POINTER}.")
    if not_searched:
        extras.append(" Collections not searched: " + "; ".join(not_searched) + ".")
    if hidden:
        extras.append(f" Note: {GRANT_UNAVAILABLE}.")
    reserve = len(tail.format(999)) + 4

    if not item.confirmed:
        # "not found" counts the collections that answered - not the scoped one, not a settled or an unread one.
        answered = answered_collections(item)
        n = len(answered)
        # The collections are named: a bare count does not say what "not found" covers.
        text = (
            f"Group-IB TI: {label} not found in {n} collection{'s' if n != 1 else ''} "
            f"searched{': ' + ', '.join(answered) if answered else ''}."
        )
        if not n and _scoped_only(item) and not item.scoped_failed and not item.not_searched:
            # The scoped collection alone on the list answered empty - it is never counted, and "0
            # collections searched" would read as if nothing had been asked.
            text = SCOPED_ONLY_NOT_FOUND.format(label, ", ".join(item.plan))
        elif not n and _scoped_answered(item):
            # It answered empty and every other listed collection is settled (403 / 404) - the same sentence.
            text = SCOPED_ONLY_NOT_FOUND.format(label, ", ".join(_scoped_answered(item)))
    else:
        n = len(item.confirmed)
        intro = f"Group-IB TI: {label} is in {n} collection{'s' if n != 1 else ''}: "

        def assemble(actor_ids: bool) -> tuple[str, bool]:
            built, any_id = segments(actor_ids)
            sentence = f" {GET_REPORT_SENTENCE}" if any_id else ""
            room = INSIGHT_CAP - reserve - len(sentence)
            ioc = _ioc_segment(item) if IOC_COLLECTION in item.confirmed else None
            text, kept, ioc_placed = intro, 0, ioc is None
            for segment in built:
                held = 0 if ioc_placed or segment == ioc else len(ioc) + 2  # the ioc/primary line is reserved
                candidate = text + ("; " if kept else "") + segment
                if len(candidate) + held > room:
                    if segment == ioc or ioc_placed:
                        break
                    continue  # a long report segment gives way to what comes after it
                text, kept = candidate, kept + 1
                ioc_placed = ioc_placed or segment == ioc
            text += f"; {tail.format(len(built) - kept)}." if kept < len(built) else "."
            return text + sentence, kept == len(built)

        text, complete = assemble(True)
        if not complete:
            text, _ = assemble(False)  # the actor's own Report ID only when there is room
    for extra in extras:
        if len(text) + len(extra) + reserve > INSIGHT_CAP:
            text += " Further collections: see the result."
            break
        text += extra
    return text[:INSIGHT_CAP]


def answered_collections(item: Enrichment) -> list[str]:
    """The collections that answered this entity's query to the end - what "not found in N
    collections searched" counts. Not the scoped one, not a settled one, not one unread or read in part."""
    return [
        slug
        for slug in dict.fromkeys([*item.plan, *item.pulled])
        if slug in item.pulled
        and slug not in EXPLICITLY_SCOPED
        and slug not in item.settled
        and slug not in item.not_searched
        and slug not in item.partial
    ]


def _failure_class(failure: Any) -> str:
    """The class of a run-level failure on one collection, for its row and the insight - fixed words only."""
    status = getattr(failure, "status", None)
    if isinstance(status, int) and not isinstance(status, bool):
        return f"HTTP {status}"
    return {
        "timeout": "timeout",
        "tls": "TLS failure",
        "connect": "connection",
        "retries": "connection",
        "deadline": "time budget",
    }.get(getattr(failure, "transport", None), "not answered")


def _scoped_answered(item: Enrichment) -> list[str]:
    """The hunting-scoped collections of the entity's own list that were asked and answered (kept nothing)."""
    return [
        slug
        for slug in item.plan
        if slug in EXPLICITLY_SCOPED
        and slug in item.pulled
        and slug not in item.scoped_failed
        and slug not in item.confirmed
    ]


def _scoped_only(item: Enrichment) -> bool:
    """Is the entity's whole list the hunting-scoped collection (``Collections`` = ``attacks/ddos``)?"""
    return bool(item.plan) and all(slug in EXPLICITLY_SCOPED for slug in item.plan)


@dataclass(slots=True)
class Sweep:
    """What the per-collection loop learned about one entity beyond the records."""

    cut: str | None = None  # the pending reason when the budget stopped the entity before any record
    denied: list[str] = field(default_factory=list)  # collections not searched / not fully searched
    denied_notes: list[str] = field(
        default_factory=list
    )  # their notes, so the pending reason names the class, not a guess


def _hide_scoped_refusal(siemplify: Any, why: str, item: Enrichment | None = None, slug: str | None = None) -> None:
    """A hunting-scoped collection whose pull was refused before keeping a record stays unnamed everywhere (its
    presence came from the unscoped /search); the log says only that one was not searched, with the reason class.
    When it is on the entity's own list (Search TI asked it directly), the class is kept for its JSON row."""
    reason = "timeout" if why.endswith(SCOPED_TIMEOUT_WHY) else _reason_class(why)
    siemplify.LOGGER.warn("a hunting-scoped collection was not searched ({})".format(reason))
    if item is not None and slug in item.plan:
        item.scoped_failed[slug] = reason


SCOPED_TIMEOUT_WHY = "did not answer (timeout)"


def _pull_collections(
    siemplify: Any,
    poller: Any,
    item: Enrichment,
    plan: list[tuple[str, str, bool]],
    max_records: int,
    *,
    keep: Any,
    deadline: float | None,
    kept_wording: str,
    on_records: Callable[[str, list[Any]], None] | None = None,
    keep_by_slug: dict[str, Callable[[Any], bool]] | None = None,
    counted: dict[str, int] | None = None,
    first_free: bool = True,
    observe: Callable[[str, list[Any], Any], None] | None = None,
) -> Sweep:
    """The shared per-collection loop of the search actions: ``plan`` is ``(slug, query, mask)`` in pull
    order. Before every pull after the first the entity's slice of the budget is checked; a spent slice
    stops the entity (``partial:`` when records were seen, else the cut reason). Per-collection refusals
    are notes; what each pull found goes onto ``item`` (and to ``on_records``). ``keep`` filters every
    pull unless ``keep_by_slug`` names another filter for that collection. ``counted``: the
    collections whose ``/search`` count is exact - one that ends unread says how many records /search reported.
    ``first_free`` False (the plain form's second round of pulls) checks the slice before the first pull too."""
    sweep = Sweep()
    counted = counted or {}
    for index, (slug, query, mask) in enumerate(plan):
        if (index or not first_free) and deadline is not None and _clock() >= deadline:
            # A hunting-scoped collection not yet pulled is
            # unconfirmed - its name (from the unscoped /search) is never shown, nor counted.
            left = [s for s, _, _ in plan[index:] if s not in EXPLICITLY_SCOPED]
            for s in left:
                item.not_searched.setdefault(s, "time budget")  # not searched, never a negative
            for s, _, _ in plan[index:]:
                # A scoped collection on the entity's own list that the budget ran out
                # before is a failed scoped collection like one cut inside its pull - its row reads "not searched"
                # with the one fixed note, and "every other collection answered 403 or 404" is never said of it. One
                # that only /search named (not on the list) stays unnamed.
                if s in EXPLICITLY_SCOPED and s in item.plan:
                    item.scoped_failed.setdefault(s, "time budget")
            if left and item.found:
                item.notes.append(
                    f"partial: the time budget was spent before {len(left)} collection(s) were searched: "
                    f"{', '.join(left)}; {kept_wording}"
                )
            elif left:
                sweep.cut = (
                    f"the time budget was spent before {len(left)} collection(s) could be searched: {', '.join(left)}"
                )
            # A counted collection the budget ran out before says how many records /search reported.
            item.notes.extend(
                _counted_note(s, counted[s], "the time budget was spent before it was searched")
                for s in left
                if s in counted
            )
            break
        item.pulled.add(slug)
        watch = (lambda rows, count, _slug=slug: observe(_slug, rows, count)) if observe is not None else None
        try:
            pull = _pull_tolerant(
                siemplify,
                poller,
                slug,
                query,
                max_records,
                mask=mask,
                keep=(keep_by_slug or {}).get(slug, keep),
                deadline=deadline,
                observe=watch,
            )
        except Exception as exc:  # noqa: BLE001 - classified: only a timeout on the scoped collection of the list is kept here
            # A slow attacks/ddos - the last collection of its lists - never fails
            # the run. A timeout on any other collection, and every other run-level failure, propagates as before.
            failure = classify(exc)
            if not (
                slug in EXPLICITLY_SCOPED
                and slug in item.plan
                and failure is not None
                and failure.transport == "timeout"
            ):
                # The run fails here, but the caller may still settle this entity from
                # what its list found - this collection never answered, so it is not searched (fixed class words),
                # never counted among the collections searched and never the only "answered" one.
                item.not_searched[slug] = _failure_class(failure)
                raise
            pull = NotRead(f"{slug} {SCOPED_TIMEOUT_WHY}", SCOPED_TIMEOUT_WHY)
        if isinstance(pull, str):
            pull = NotRead(pull, pull.split(" ", 1)[-1])  # a bare note (the earlier form) reads as before
        if isinstance(pull, NotRead):
            if slug in EXPLICITLY_SCOPED:
                _hide_scoped_refusal(siemplify, pull.note, item, slug)
                continue
            note = _counted_note(slug, counted[slug], pull.why) if slug in counted else pull.note
            siemplify.LOGGER.warn(note)
            item.notes.append(note)
            sweep.denied.append(slug)
            sweep.denied_notes.append(note)
            item.not_searched[slug] = _reason_class(pull.note)
            continue
        records = pull.records
        cut_in_pull = False
        if not pull.exhausted:
            item.more.add(slug)
        if pull.refused_why and slug in EXPLICITLY_SCOPED and not records:
            _hide_scoped_refusal(siemplify, pull.refused_why, item, slug)  # nothing kept - unconfirmed, never named
        elif pull.refused_why:
            # /search succeeded, so the key and the URL are fine: this collection's route refused (403),
            # could not parse a cold query after pages were read (400), or did not answer after the
            # SDK's retries (5xx, a dropped connection). It says nothing about the other collections,
            # so the entity goes on with them. Pages already read are kept; a refusal after a complete
            # (short) page changes nothing.
            what = pull.refused_why
            rerun = " - re-run" if what.startswith("did not answer") else ""
            if pull.pages == 0:
                note = (
                    _counted_note(slug, counted[slug], what)
                    if slug in counted
                    else f"{slug} {what}{NOT_SEARCHED}{rerun}"
                )
                sweep.denied.append(slug)
                sweep.denied_notes.append(note)
            elif pull.truncated and not records:
                # Pages were read but none held the value, and the rest was refused: this collection's
                # answer is unknown, exactly like an unread one.
                note = f"{slug} {what} after {pull.pages} page(s) before any matching record{NOT_FULLY_SEARCHED}{rerun}"
                sweep.denied.append(slug)
                sweep.denied_notes.append(note)
            elif pull.truncated:
                note = f"partial: {slug} {what} after {pull.pages} page(s); {kept_wording}"
                item.partial[slug] = _reason_class(what)
            else:
                note = None
            if note:
                siemplify.LOGGER.warn(note)
                item.notes.append(note)
        elif pull.truncated and pull.capped:
            # The page cap stopped a filtered pull that kept answering token matches: this collection's answer is
            # unknown when nothing matched (not "not found"), partial when records were seen; the other collections
            # are still pulled - the cap is per pull, not a budget.
            if records:
                note = (
                    f"partial: {slug} reached the page cap after {pull.pages} page(s) of token matches; {kept_wording}"
                )
                item.partial[slug] = "page cap"
            elif slug in EXPLICITLY_SCOPED and slug in item.plan:
                # The scoped collection of the list never leaves the entity
                # pending - the cap is deterministic, so it would on every run. Not searched: a row and a note;
                # alone on the list the run fails naming the class.
                siemplify.LOGGER.warn("a hunting-scoped collection was not searched (page cap)")
                item.scoped_failed[slug] = "page cap"
                continue
            else:
                note = (
                    f"{slug} reached the page cap after {pull.pages} page(s) of token matches before any matching "
                    f"record{NOT_FULLY_SEARCHED}"
                )
                sweep.denied.append(slug)
                sweep.denied_notes.append(note)
            siemplify.LOGGER.warn(note)
            item.notes.append(note)
        elif pull.truncated:
            # This entity's share of the budget is spent inside the pull: the remaining collections are
            # not pulled. With records already seen the result is written from them and says so; with
            # none seen the answer is unknown (not "not found") and the entity stays pending.
            cut_in_pull = True
            if slug in EXPLICITLY_SCOPED and slug in item.plan and not records:
                # The scoped collection of the list read full pages without a whole-value record and the slice ended -
                # it was not searched. Alone on the list that fails the run; otherwise a row and a note.
                siemplify.LOGGER.warn("a hunting-scoped collection was not searched (time budget)")
                item.scoped_failed[slug] = "time budget"
            else:
                item.notes.append(
                    f"partial: the time budget cut the paging of {slug} after {pull.pages} page(s); {kept_wording}"
                )
                item.partial[slug] = "time budget"
        if records:
            item.found = True
            item.collections[slug] = len(records)
            item.records[slug] = records
            item.portal_link = item.portal_link or _portal_link(records)
            # Count, ids and links captured now - the result-size trim may drop records later.
            item.confirmed[slug] = (
                len(records),
                len(records) >= max_records,
                [(_insight_id(r), r.get("portalLink") if isinstance(r, dict) else None) for r in records[:INSIGHT_IDS]],
            )
            item.not_searched.pop(slug, None)
            if on_records is not None:
                on_records(slug, records)
        elif slug in sweep.denied and slug not in item.not_searched:
            item.not_searched[slug] = _reason_class(sweep.denied_notes[-1])
        if cut_in_pull:
            if not records and slug not in item.scoped_failed:
                item.not_searched[slug] = "time budget"
            for s, _, _ in plan[index + 1 :]:
                item.not_searched.setdefault(s, "time budget")
            if not item.found:
                sweep.cut = "the time budget cut its lookup before any record was seen"
            break
    return sweep


def _settle(item: Enrichment, sweep: Sweep) -> bool:
    """``Search Compromised Email``: decide whether the entity's answer is unknown (``True``: pending, nothing written)
    after the loop: nothing found and the budget cut it, nothing found and part of what ``/search`` named was never
    (fully) searched, or nothing found and ``/search`` itself was incomplete - "not found"
    would be false and would erase an earlier verdict. Found despite an incomplete ``/search``: written with its
    ``partial:`` note. (``Search TI`` has its own rule: ``_settle_search``.)"""
    incomplete = item.search_incomplete is not None
    if incomplete and not item.found:
        item.notes.append(item.search_incomplete)
    elif incomplete and item.search_partial:
        item.notes.append(item.search_partial)
    if sweep.cut and not item.found:
        item.pending_reason = sweep.cut
        return True
    if sweep.denied and not item.found:
        # The reason carries the per-collection classes, so run history names them (403, 404, 400
        # twice, 400 not retried, 5xx, dropped, page cap reached) instead of a generic guess.
        # The slug stripped: one entry per class - except a counted note, whose count belongs to its collection.
        classes = sorted({
            note if ": Group-IB /search reports " in note else note.split(" ", 1)[1] for note in sweep.denied_notes
        })
        item.pending_reason = (
            "collection(s) /search named could not be searched before the lookup completed: " + "; ".join(classes)
        )
        return True
    if incomplete and not item.found:
        item.pending_reason = item.search_incomplete
        return True
    return False


def _incomplete_over_earlier(item: Enrichment) -> bool:
    """Found, but this run was incomplete - ``/search`` did not finish, or a collection stayed unread for a transient
    reason (the budget, a cold 400, a 5xx, a drop; a 403 / 404 / page cap is settled, not transient) - while the
    entity's
    earlier run found it (an earlier not-found never blocks a find; the late plain form alone counts only
    when that earlier find named messenger, git repository or discord):
    that verdict is kept, nothing is written."""
    # A collection read only in part (item.partial) for a transient reason counts like an unread one.
    transient = any(cls not in _SETTLED_CLASSES for cls in (*item.not_searched.values(), *item.partial.values()))
    # The late plain form only adds the note - unless the earlier verdict came from a collection only the
    # plain form names (messenger, git repository, discord): this run could not have seen it, so it holds the verdict
    # back.
    late = item.search_incomplete is not None and (not item.bare_only or item.earlier_bare_only)
    return item.earlier_verdict and (late or transient)


def _note_named(siemplify: Any, item: Enrichment, named: dict[str, int], collections: set[str] | None) -> None:
    """The log lines and notes about collections /search named that this run does not pull (not case-shaped, or not in
    Collections) - names only, never a value."""
    for slug in named:
        if slug not in CASE_COLLECTIONS:
            siemplify.LOGGER.info("Skipping /search hit in {} (not a case-shaped collection)".format(slug))
    if collections is not None:
        for slug in _cheap_first(s for s in named if s in CASE_COLLECTIONS and s not in collections):
            siemplify.LOGGER.info("Skipping {} (named by /search, not in Collections)".format(slug))
            item.notes.append(f"{slug} named by /search, not in Collections")


def _merge_sweep(into: Sweep, other: Sweep) -> None:
    into.cut = into.cut or other.cut
    into.denied.extend(other.denied)
    into.denied_notes.extend(other.denied_notes)


def _what_was_incomplete(item: Enrichment) -> str:
    """What made a held entity's run incomplete - the late /search (its fixed note up to the colon) and the
    collections left unread or read in part for a transient reason (names only)."""
    parts = []
    if item.search_incomplete is not None and (not item.bare_only or item.earlier_bare_only):
        parts.append(item.search_incomplete.split(":", 1)[0])
    unread = [slug for slug, cls in (*item.not_searched.items(), *item.partial.items()) if cls not in _SETTLED_CLASSES]
    if unread:
        parts.append("not read: " + ", ".join(dict.fromkeys(unread)))
    return "; ".join(parts)


def _enrich_emails(
    siemplify: Any,
    poller: Any,
    items: list[Enrichment],
    max_records: int,
    *,
    mask: bool,
    deadline: float | None,
    collections: set[str] | None = None,
) -> None:
    """``Search Compromised Email``: per entity, the poller's deadline is the end of its slice. ``/search``
    is asked with the ``email:`` form and the case-shaped collections it named - or those listed in ``Collections``,
    whatever ``/search`` answered - are pulled; only then is the plain form asked (never when ``Collections`` is set,
    not once the slice is spent - those collections are then unknown) and the bare-only collections it newly named
    are pulled - every case-shaped one it newly named when the email: form itself was late. Each form is read by the
    45 s rule (with ``Collections`` set, lateness never counts); an incomplete answer is pending when nothing was found
    and never overwrites an earlier found verdict."""
    try:
        for index, item in enumerate(items):
            if _time_is_up(deadline, index):
                break
            slice_end = _slice(deadline, len(items) - index)
            _set_deadline(poller, slice_end)
            _log_budget(siemplify, slice_end)
            item.queried = True  # /search was asked for the address
            position = (index + 1, len(items))
            answer = _search_hits(siemplify, poller, item, EMAIL_SEARCH_QUERY.format(item.value), position=position)
            if answer is None:
                continue  # /search rejected the value, or the deadline stopped it: pending
            hits, seconds = answer
            named = _named_hits(hits)
            # A count is shown only where the `email:` form's count is exact.
            counted = {slug: n for slug, n in named.items() if slug in EXACT_COUNT_COLLECTIONS and n > 0}
            # With Collections set the pulls are the analyst's list, not what /search named - a late /search
            # does not make the entity incomplete, and the plain form is not sent at all.
            email_late = seconds >= SEARCH_DEADLINE_SUSPECT
            if email_late and collections is None:
                item.search_incomplete, item.search_partial = (
                    SEARCH_LATE_WHY.format(seconds),
                    SEARCH_LATE_PARTIAL.format(seconds),
                )
            severities: list[Any] = []

            def on_records(slug: str, records: list[Any]) -> None:
                severities.extend(get_path(r, "evaluation.severity") for r in records if isinstance(r, dict))
                refs = item.record_refs.setdefault(slug, [])
                for record in records:
                    # A plain text or number id only: a list id (compromised/breacheddb) is not fetched by id.
                    rid = record.get("id") if isinstance(record, dict) else None
                    if (
                        isinstance(rid, (str, int))
                        and not isinstance(rid, bool)
                        and _SAFE_ID.match(str(rid))
                        and str(rid) not in [r for r, _ in refs]
                    ):
                        if len(refs) < INSIGHT_IDS:
                            refs.append((str(rid), record.get("portalLink")))
                for record in records:
                    for path in CASE_COLLECTIONS[slug].time_paths:
                        seen = get_path(record, path)
                        if isinstance(seen, (str, int, float)) and not isinstance(seen, bool) and seen:
                            item.context["last_seen"] = _latest(item.context.get("last_seen"), str(seen))

            def pulls(slugs: list[str], *, first_free: bool = True) -> Sweep:
                plan = [
                    (slug, f"{EMAIL_QUERY_FIELD[slug]}:{item.value}" if slug in EMAIL_QUERY_FIELD else item.value, mask)
                    for slug in slugs
                ]
                # q=<email> also matches by e-mail domain on some feeds: keep only the records that carry
                # the address itself, so another user's credentials never land on this entity.
                return _pull_collections(
                    siemplify,
                    poller,
                    item,
                    plan,
                    max_records,
                    keep=_token_matcher(item.value),
                    deadline=slice_end,
                    kept_wording="verdict from the records seen",
                    on_records=on_records,
                    counted=counted,
                    first_free=first_free,
                )

            # The email: form's collections - or the Collections list - are pulled first ...
            _note_named(siemplify, item, named, collections)
            first = (
                _cheap_first(sorted(collections))
                if collections is not None
                else _cheap_first(s for s in named if s in CASE_COLLECTIONS)
            )
            sweep = pulls(first)
            pulled = set(first)
            # ... then the plain form - the only one naming messenger, git repository and discord - and only the
            # bare-only
            # collections it newly names. It is never sent when Collections is set - the listed collections are pulled
            # directly, so its answer would never be used (and its lateness, 400 or a spent slice must not leave a fully
            # pulled entity pending).
            if collections is None and not sweep.cut:
                if slice_end is not None and _clock() >= slice_end:
                    if item.search_incomplete is None:
                        item.search_incomplete = item.search_partial = BARE_NOT_ASKED_WHY
                        item.bare_only = True
                else:
                    answer = _search_hits(siemplify, poller, item, item.value, position=position)
                    if answer is None:
                        # A plain form rejected (400) or stopped by the deadline after the email: form completed
                        # leaves only the bare-only collections unknown - the email: form's pulls stand, the entity goes
                        # on.
                        failed = item.notes.pop() if item.notes else ""
                        item.pending_reason = None
                        what = (
                            "did not answer within the time budget"
                            if failed == SEARCH_DEADLINE_WHY
                            else "rejected the query (HTTP 400)"
                        )
                        if item.search_incomplete is None:
                            item.search_incomplete = item.search_partial = BARE_FAILED_WHY.format(what)
                            item.bare_only = True
                        answer = ([], 0.0)
                    bare_hits, bare_seconds = answer
                    bare_named = {slug: n for slug, n in _named_hits(bare_hits).items() if slug not in named}
                    if bare_seconds >= SEARCH_DEADLINE_SUSPECT and item.search_incomplete is None:
                        item.search_incomplete = item.search_partial = BARE_LATE_WHY.format(bare_seconds)
                        item.bare_only = True
                    _note_named(siemplify, item, bare_named, None)
                    # After a late email: form (its list may be cut) every case-shaped collection the plain form newly
                    # names is pulled; after a complete one only the bare-only collections (the plain form over-names).
                    wanted = CASE_COLLECTIONS if email_late else BARE_ONLY_COLLECTIONS
                    second = _cheap_first(s for s in bare_named if s in wanted and s not in pulled)
                    if second:
                        _merge_sweep(sweep, pulls(second, first_free=False))
            if _settle(item, sweep):
                continue  # unknown, not "not found": stays not done -> summary.pending
            ranked = sorted(
                (s for s in severities if isinstance(s, str) and s),
                key=lambda s: derived_from_severity(s).value or -1,
                reverse=True,
            )
            item.score = derived_from_severity(ranked[0]) if ranked else NO_SCORE
            if item.found and item.score.source == SOURCE_NONE:
                item.notes.append("found without an evaluation.severity: no score derived")
            if _incomplete_over_earlier(item):
                item.held = True  # pending; the result JSON still carries what was found
                item.notes.append(EARLIER_KEPT)
                item.pending_reason = f"{EARLIER_KEPT} ({_what_was_incomplete(item)})"  # run history says what
                continue
            item.done = True
    finally:
        _set_deadline(poller, deadline)  # the run's lookup deadline for whatever follows the entity loop


@dataclass(slots=True)
class SearchRun:
    """What one Search TI run carries beyond its entities - the option, and the grant list read first."""

    ask_global: bool = False  # `Also ask global search`
    granted: set[str] | None = None  # the grant list; None when it could not be read (or no entity needed a lookup)
    grant_failed: bool = False  # the read was made and the list is unreadable


def _read_grants_first(siemplify: Any, poller: Any, run: SearchRun) -> None:
    """``user/granted_collections`` is read once, before the first lookup - without ``/search`` nothing else proves the
    key
    and the API URL before the per-collection tolerance starts. A 401 / 403 (the credentials, or a temporary
    account-wide block), a 404 (the API URL), a 429, a timeout and a TLS failure propagate and fail the run; a 5xx, a
    dropped connection or a wrong shape leave the list unreadable and the run carries on - a 403 on a collection is
    then unanswered, never "not granted". The list classifies; it never gates a request."""
    try:
        granted = poller.send_request(endpoint="user/granted_collections")
    except NotFoundException:
        raise
    except Exception as exc:  # noqa: BLE001 - classified: only what says nothing about the key or the URL is tolerated
        failure = classify(exc)
        unreadable = failure is not None and (
            (failure.status is not None and failure.status >= 500)
            or failure.transport in ("connect", "retries")
            or failure.kind == "unexpected_response"
        )
        if not unreadable:
            raise
        granted = None
    if isinstance(granted, list):
        named = {
            SEARCH_SLUGS.get(g.get("collection"), g.get("collection"))
            for g in granted
            if isinstance(g, dict) and isinstance(g.get("collection"), str)
        }
        if named:
            run.granted = named
            return
        # A list that names no collection (``[]`` - an expired licence - or entries whose
        # ``collection`` key was renamed) says nothing about any target: unreadable, so a 403 is never "not granted".
    run.grant_failed = True
    siemplify.LOGGER.warn(
        "Search TI: the grant list could not be read - a collection answering HTTP 403 is treated as unanswered, not "
        "as not granted"
    )


def _settle_search(item: Enrichment, sweep: Sweep, granted: set[str] | None) -> bool:
    """Is the entity's answer unknown (``True``: pending)?

    *Settled* collections never block a verdict: a 404 (not at this API) and a 403 on a collection the readable grant
    list does not name. The *time budget* does not either: a slice spent part-way ends the entity with what was searched
    (a pending entity would get no insight, and Search TI writes nothing an incomplete answer could overwrite) - unless
    no collection answered at all. A collection that *failed* (a 403 on a granted collection, a 400, a 5xx, a drop, the
    page cap) with nothing found anywhere leaves the entity pending, naming the class."""
    failed: list[str] = []
    for slug, note in zip(sweep.denied, sweep.denied_notes):
        reason = item.not_searched.get(slug) or _reason_class(note)
        if reason == "HTTP 404":
            item.settled[slug] = STATUS_NOT_AVAILABLE
        elif reason == "HTTP 403" and granted is not None and slug not in granted:
            item.settled[slug] = STATUS_NOT_GRANTED
        elif reason != "time budget":
            failed.append(note)
    cut = [slug for slug, reason in item.not_searched.items() if reason == "time budget" and slug not in item.confirmed]
    if cut and not any(n.startswith("partial: the time budget was spent before") for n in item.notes):
        item.notes.append(f"not searched (time budget): {', '.join(cut)} - {BUDGET_POINTER}")
    if item.search_partial and item.search_partial not in item.notes:
        item.notes.append(item.search_partial)  # an incomplete /search is a note, never a pending entity
    if item.found:
        return False
    if _scoped_only(item) and item.scoped_failed and all(slug in item.scoped_failed for slug in item.plan):
        # The scoped collection is the whole list and its request failed - nothing was examined, so this is
        # never "not found". A refusal (403 / 404) is the licence condition (NOTHING_AVAILABLE_WHY); anything else
        # names its class.
        classes = sorted(set(item.scoped_failed.values()))
        if set(classes) <= {"HTTP 403", "HTTP 404"}:
            item.pending_reason = NOTHING_AVAILABLE_WHY
        else:
            item.pending_reason = SCOPED_ONLY_FAILED_WHY.format(", ".join(item.plan), ", ".join(classes))
            item.scoped_only_failed = (", ".join(item.plan), tuple(classes))
        return True
    refused = {
        item.not_searched.get(slug) or _reason_class(note) for slug, note in zip(sweep.denied, sweep.denied_notes)
    }
    # A refusal followed by a spent time budget (collections never started, or a pull the
    # budget stopped part-way) is the time-budget outcome below - "every one answered 403 or 404" would be untrue.
    if (
        item.plan
        and sweep.denied
        and refused <= {"HTTP 403", "HTTP 404"}
        and not answered_collections(item)
        and not cut
        and not item.partial
    ):
        # Nothing found and no collection answered - every one on the list refused (settled or not, the grant
        # list readable or not). That is the account's licence or the API URL, never "not found in 0 collections".
        if _scoped_answered(item):
            # The scoped collection of the list answered (empty) - something was examined,
            # exactly as when it is alone on the list: done, "not found in attacks/ddos (...)"; the refused
            # collections keep their status in the JSON. A 403 on a *granted* collection is still that collection's
            # failure, below.
            if not failed:
                return False
        else:
            classes = sorted(set(item.scoped_failed.values()) - {"HTTP 403", "HTTP 404"})
            if classes:
                # The scoped collection failed otherwise (5xx, a drop, a timeout, the budget, the page cap): unknown.
                slugs = ", ".join(slug for slug in item.plan if slug in item.scoped_failed)
                item.pending_reason = UNEXAMINED_WHY.format(slugs, ", ".join(classes))
                item.unexamined = (slugs, tuple(classes))
            else:
                item.pending_reason = NOTHING_AVAILABLE_WHY
            return True
    if failed:
        # One entry per class (the slug stripped), so run history names 403, 400, 5xx, a drop or the page cap.
        classes = sorted({note.split(" ", 1)[1] for note in failed})
        item.pending_reason = "collection(s) could not be searched before the lookup completed: " + "; ".join(classes)
        return True
    if cut and not answered_collections(item):
        item.pending_reason = sweep.cut or "the time budget was spent before any collection could be searched"
        return True
    return False


def _ask_global_search(
    siemplify: Any, poller: Any, item: Enrichment, *, position: tuple[int, int], slice_end: float | None
) -> dict[str, int] | None:
    """The optional ``/search`` step: the collections it named with their counts, or ``None`` when it was not
    asked or did not answer. Whatever happens here is a note on the entity - never a pending entity: a slice with less
    than ``SEARCH_OPTION_SECONDS`` left, a 400, a deadline stop, a 5xx or a dropped connection. An answer at or after
    ``SEARCH_DEADLINE_SUSPECT`` is the server's ~50 s cut: its list is used and marked incomplete.
    A 401, 403, 404, 429, a timeout, a TLS failure and a wrong shape stay the run's condition."""
    if slice_end is not None and slice_end - _clock() < SEARCH_OPTION_SECONDS:
        siemplify.LOGGER.warn(SEARCH_NOT_ASKED_WHY)
        item.notes.append(SEARCH_NOT_ASKED_WHY)
        return None
    named: dict[str, int] = {}
    for number, query in enumerate(_search_queries(item.kind, item.value)):
        if number and slice_end is not None and _clock() >= slice_end:
            # The slice is checked before the host query; spent, the entity's /search is incomplete.
            if item.search_incomplete is None:
                item.search_incomplete = item.search_partial = HOST_NOT_ASKED_PARTIAL
            break
        try:
            answer = _search_hits(siemplify, poller, item, query, position=position)
        except NotFoundException:
            raise
        except Exception as exc:  # noqa: BLE001 - classified: a 5xx or a drop on the optional step is a note
            failure = classify(exc)
            if failure is not None and failure.status is not None and failure.status >= 500:
                what = f"did not answer (HTTP {failure.status} after the SDK's retries)"
            elif failure is not None and failure.transport == "connect":
                what = "did not answer (connection failed)"
            else:
                raise
            note = SEARCH_OPTION_FAILED.format(what)
            siemplify.LOGGER.warn(note)
            item.notes.append(note)
            return named or None
        if answer is None:
            # _search_hits noted the 400 or the deadline stop and marked the entity pending: here it is only the note.
            deadline_stop = item.pending_reason == SEARCH_DEADLINE_WHY
            item.pending_reason = None
            if deadline_stop and item.search_incomplete is None:
                item.search_incomplete = SEARCH_DEADLINE_WHY
            return named or None
        hits, seconds = answer
        if seconds >= SEARCH_DEADLINE_SUSPECT and item.search_incomplete is None:
            item.search_incomplete, item.search_partial = (
                SEARCH_LATE_WHY.format(seconds),
                SEARCH_LATE_PARTIAL.format(seconds),
            )
        for slug, count in _named_hits(hits).items():
            named[slug] = max(named.get(slug, 0), count)  # two forms of one value: the larger count, never a sum
    return named


def _search_entities(
    siemplify: Any,
    poller: Any,
    items: list[Enrichment],
    max_records: int,
    *,
    mask: bool,
    deadline: float | None,
    collections: set[str] | None,
    search_tag: str | None,
    run: SearchRun | None = None,
) -> None:
    """``Search TI``: per entity, one filtered pull per collection of its type's target
    list (``SEARCH_TARGETS``) - or of ``Collections``, which replaces that list - with the existing machinery: the query
    form per collection, the whole-token filter, ``Max records``, the entity's slice of the time budget as the poller's
    deadline. ``/search`` is asked only when ``Also ask global search`` is on, after the pulls, and
    what it names beyond the list is pulled when in the cap table and neither compromised nor
    tokenising, else left as a pointer. The grant list is read once, before the first lookup."""
    run = run if run is not None else SearchRun()
    grants_read = False
    try:
        for index, item in enumerate(items):
            if _time_is_up(deadline, index):
                break
            reason = _unsupported_reason(item.kind, item.value)
            if reason:
                item.notes.append(
                    f"not searched: {reason}"
                )  # nothing to find for a private address or an internal name
                item.done = True
                continue
            if not grants_read:
                _set_deadline(poller, deadline)
                _read_grants_first(siemplify, poller, run)
                grants_read = True
            slice_end = _slice(deadline, len(items) - index)
            _set_deadline(poller, slice_end)
            _log_budget(siemplify, slice_end)
            item.queried = True
            targets = SEARCH_TARGETS.get(item.kind, ())
            if collections is None:
                listed, via = list(targets), VIA_TARGET
            else:
                # Collections replaces the list: the type's own order first, then the rest cheap-first.
                listed = [slug for slug in targets if slug in collections] + _cheap_first(
                    sorted(collections - set(targets))
                )
                via = VIA_COLLECTIONS
            # The scoped collection (attacks/ddos) is asked last with
            # Collections set too, so a slow answer from it can push no other collection out of the time budget.
            listed = [slug for slug in listed if slug not in EXPLICITLY_SCOPED] + [
                slug for slug in listed if slug in EXPLICITLY_SCOPED
            ]
            item.plan = list(listed)
            item.via = {slug: via for slug in listed}
            # The phishing feed is queried and filtered by the URL's host (its records never hold the URL as entered).
            keep_by_slug: dict[str, Callable[[Any], bool]] = {}
            host = _url_host_ascii(item.value) if item.kind == KIND_URL else None
            if host:
                keep_by_slug[PHISHING_GROUP] = _token_matcher(host)

            def on_records(slug: str, records: list[Any], _item: Enrichment = item) -> None:
                # What the insight and reports[] show is captured now - the result-size trim may drop records later.
                if slug in REPORT_TITLE_FIELD:
                    _item.reports.extend(_report_entry(slug, record) for record in records)
                fields = _display_fields(slug, records)
                if fields:
                    _item.display[slug] = fields

            def observe(slug: str, records: list[Any], count: Any, _item: Enrichment = item) -> None:
                if slug == IOC_COLLECTION:
                    _observe_ioc(_item, records, count)

            def pulls(
                slugs: list[str],
                *,
                first_free: bool = True,
                _item: Enrichment = item,
                _keep: Any = keep_by_slug,
                _end: Any = slice_end,
            ) -> Sweep:
                plan = [(slug, _query_form(slug, _item.kind, _item.value, search_tag), mask) for slug in slugs]
                return _pull_collections(
                    siemplify,
                    poller,
                    _item,
                    plan,
                    max_records,
                    keep=_token_matcher(_item.value),
                    deadline=_end,
                    kept_wording="the records read are kept",
                    keep_by_slug=_keep,
                    on_records=on_records,
                    first_free=first_free,
                    observe=observe,
                )

            sweep = pulls(listed)
            if run.ask_global and not search_tag:
                try:
                    named = _ask_global_search(
                        siemplify, poller, item, position=(index + 1, len(items)), slice_end=slice_end
                    )
                    extra: list[str] = []
                    for slug in named or {}:
                        if slug not in FEED_LIMITS:
                            # A name outside the integration's table is never requested.
                            siemplify.LOGGER.info(
                                "Skipping /search hit in {} (not a collection this integration pulls)".format(slug)
                            )
                            item.notes.append(f"{slug} named by /search is not a collection this integration pulls")
                            continue
                        count = named[slug]
                        item.search_counts[slug] = count
                        if slug in item.via:
                            continue  # on the list already: asked directly, only the count is new (never pulled twice)
                        item.via[slug] = VIA_SEARCH
                        informational = f"({count} token matches, informational)"
                        if collections is not None:
                            item.notes.append(f"{slug} named by /search, not in Collections")
                            item.unpulled[slug] = "not pulled - not in Collections"
                        elif slug.startswith("compromised/"):
                            item.notes.append(
                                f"{slug}: compromised data - use Search Compromised Email; name the collection in "
                                f"Collections to pull anyway {informational}"
                            )
                            item.unpulled[slug] = (
                                "not pulled - compromised data: name it in Collections, or use Search Compromised Email"
                            )
                        elif slug in TOKENISING_COLLECTIONS:
                            item.notes.append(
                                f"{slug}: not pulled - the feed tokenises the value; name it in Collections to pull "
                                f"anyway {informational}"
                            )
                            item.unpulled[slug] = "not pulled - the feed tokenises the value: name it in Collections"
                        else:
                            extra.append(slug)
                    if extra:
                        _merge_sweep(sweep, pulls(_cheap_first(extra), first_free=False))
                except Exception:
                    # /search runs after the list, so a run-level failure on it (a 429, a
                    # timeout, TLS, 401/403, a wrong shape) or on a pull it caused must not discard what the list
                    # found: the entity is settled from its own pulls first, then the failure fails the run as before.
                    # An entity with nothing found and no collection answered stays pending - never "not found".
                    item.hide_unconfirmed_scoped()
                    if not _settle_search(item, sweep, run.granted) and (item.found or answered_collections(item)):
                        item.done = True
                    raise
            item.hide_unconfirmed_scoped()
            if _settle_search(item, sweep, run.granted):
                continue  # unknown, not "not found": stays not done -> summary.pending
            item.done = True
    finally:
        _set_deadline(poller, deadline)


# -- WHOIS ------------------------------------------------------------------------------------


GRAPH_GRANT = "utils/graph"
GRAPH_NOT_GRANTED = (
    "Group-IB API answered HTTP 404 for utils/graph/domain and {grant} is not among this account's granted entries "
    "(user/granted_collections): the WHOIS route is not granted to this account, or not exposed at this API URL - "
    "Ping's result lists the granted entries. Check the grant and the API URL (it must end with /api/v2/)."
).format(grant=GRAPH_GRANT)
# An IP never answers 404 (an unknown or invalid IP is a 200 with every value empty), so a 404 on utils/graph/ip is
# the route missing: the API URL, or the grant - an Address-only run has no probe to tell them apart, so the message
# names both. Fixed text: the server's body is not repeated.
GRAPH_IP_NOT_FOUND = (
    "Group-IB API answered HTTP 404 for utils/graph/ip: an unknown IP is a 200 with empty values, so the WHOIS route "
    "is "
    "missing at this API URL (the API URL is wrong or a proxy strips its path - it must end with /api/v2/), or "
    f"{GRAPH_GRANT} is not granted to this account - Ping's result lists the granted entries."
)


def _grants_graph(granted: Any) -> bool:
    """Whether a ``user/granted_collections`` body lists the WHOIS route (a non-feed entry)."""
    return isinstance(granted, list) and any(
        isinstance(g, dict) and g.get("collection") == GRAPH_GRANT for g in granted
    )


WHOIS_MAX_STRIPS = 3  # labels stripped at most while walking a host name up to its registrable domain
WHOIS_NOT_FOUND_NOTE = "no WHOIS record (HTTP 404)"
WHOIS_BUDGET_WHY = "the time budget was spent before the registrable domain was looked up - re-run with fewer entities"
# One utils/graph/ip answer can take most of a minute (a record of over 100 MB), so an IP lookup after the first starts
# only with
# min(60 s, half the lookup budget) left. Domain walks keep their per-entity slice (domain answers take a few seconds).
GRAPH_CALL_ALLOWANCE = 60.0
WHOIS_ALLOWANCE_WHY = (
    "less time was left than one WHOIS lookup may take (up to about a minute on a very large "
    "registry record) - re-run with fewer entities"
)
# The note on a too-large answer (fixed text; the cap figure from the cap). Starts with WHOIS_TOO_LARGE_START.
WHOIS_TOO_LARGE = (
    "WHOIS record too large (more than {} MiB, mostly registry history): only the part before the history was read"
)
WHOIS_TOO_LARGE_LOG = "WHOIS answer over the {} MiB cap: entity {} - only the part before the registry history was read"


class _SliceSpent(Exception):
    """The entity's share of the time budget is gone before a further graph request (never raised to the user)."""


def _afford(slice_end: float | None) -> None:
    if slice_end is not None and _clock() >= slice_end:
        raise _SliceSpent


def _is_sld(body: Any) -> bool:
    """``is_sld`` (camelCase fallback). Absent → True: a body predating the flag reads as the registered domain."""
    flag = body.get("is_sld", body.get("isSld")) if isinstance(body, dict) else None
    return flag is not False


def _usable_hint(body: Any, queried: str) -> str | None:
    """The undocumented ``sld`` of a non-registered host's answer, when it may be sent: a string that passes
    ``detect`` (normalised, IDNA round-trip), is a proper suffix of the queried host and is not an internal
    name. Server text is never sent or written as ``whois_domain`` otherwise."""
    hint = body.get("sld") if isinstance(body, dict) else None
    if not isinstance(hint, str):
        return None
    hint = detect(KIND_DOMAIN, hint)
    if not hint or hint == queried or not queried.endswith("." + hint) or _unsupported_reason(KIND_DOMAIN, hint):
        return None
    return hint


def _zone(body: Any) -> str | None:
    """The ``zone`` of a graph answer (the public suffix the server put the name under), normalised."""
    zone = body.get("zone") if isinstance(body, dict) else None
    return _idna(zone) if isinstance(zone, str) else None


def _graph_domain(poller: Any, value: str, state: dict[str, bool]) -> Any:
    """One ``utils/graph/domain`` GET: the body, or ``None`` for a 404 that may be trusted. A 404 is "no record"
    only on a proven API URL: once some request in the run answered (``state["proven"]``), or after one probe of
    ``user/granted_collections`` - whose own 404 propagates as the lookup-404 failure (API URL) and whose list
    must name ``utils/graph`` (else the route is not granted / exposed: FAILED naming the grant)."""
    try:
        body = poller.graph_domain_search(
            value
        )  # the library's method: the same GET utils/graph/domain?domain=<value>, through send_request
    except NotFoundException:
        if not state["proven"]:
            granted = poller.send_request(endpoint="user/granted_collections")  # a 404 here is the API URL: propagates
            if not _grants_graph(granted):
                raise IntegrationError(GRAPH_NOT_GRANTED, status=404)
            state["proven"] = True
        return None
    state["proven"] = True
    return body


def _registrable_domain(
    poller: Any, value: str, state: dict[str, bool], slice_end: float | None
) -> tuple[Any, str | None, str | None]:
    """``(body, whois_domain, note)`` for a domain entity: the record of its registrable domain, or no record.

    WHOIS is per registered domain and the graph does not fold a host name onto it:
    a host it knows answers 200 with ``is_sld: false``, empty ``whois[]`` and an undocumented
    ``sld`` naming the registrable domain; an unknown deeper host answers 404. So the value is queried as
    entered, then (a) a usable ``sld`` hint (``_usable_hint``) is followed once - a hint that answers 404 hands
    back to the walk, (b) ``is_sld`` true (or absent) is the record, (c) otherwise the leftmost label is
    stripped and the walk goes on - at most ``WHOIS_MAX_STRIPS`` strips and never below two labels, and never
    at or below the ``zone`` of an answer already seen (``mail.<name>.co.uk`` -> ``<name>.co.uk``; ``co.uk``
    itself is not asked once an answer named it as the zone). No Public Suffix List is consulted, so a walk made
    only of 404s can still ask a two-label public suffix. A value that answered 404 in this walk is not
    asked twice. Every further request is checked against the entity's time slice first. A walk that ends on
    404s is "no record"; one that ends on a 200 that is still not a registered domain and carries no usable
    hint is "no registrable domain found"."""
    seen_404: set[str] = set()
    zone: str | None = None

    def ask(candidate: str, first: bool = False) -> Any:
        if candidate in seen_404:
            return None
        if not first:
            _afford(slice_end)
        try:
            answer = _graph_domain(poller, candidate, state)
        except Exception as exc:
            too_large = _too_large_of(exc)
            if too_large is not None:
                too_large.candidate = candidate  # the domain whose answer was too large (looked up X)
            raise
        if answer is None:
            seen_404.add(candidate)
        return answer

    queried, strips = value, 0
    body = ask(queried, first=True)
    while True:
        if body is not None:
            zone = _zone(body) or zone
            if _is_sld(body):
                return body, queried, None
            hint = _usable_hint(body, queried)
            if hint:
                hinted = ask(hint)
                if hinted is not None:
                    return hinted, hint, None
        labels = queried.split(".")
        candidate = ".".join(labels[1:])
        below_zone = zone is not None and (candidate == zone or zone.endswith("." + candidate))
        if strips >= WHOIS_MAX_STRIPS or len(labels) <= 2 or below_zone:
            return None, None, WHOIS_NOT_FOUND_NOTE if body is None else f"no registrable domain found above {value}"
        queried, strips = candidate, strips + 1
        body = ask(queried)


def _in_range(value: str, start: Any, end: Any) -> bool:
    """Whether IP ``value`` lies inside ``start`` - ``end`` (same version); False on anything unparsable."""
    try:
        ip, low, high = ipaddress.ip_address(value), ipaddress.ip_address(str(start)), ipaddress.ip_address(str(end))
    except ValueError:
        return False
    return ip.version == low.version == high.version and low <= ip <= high


WHOIS_INSIDE_TOO_LARGE = "not asked: inside a range whose WHOIS record is too large (more than {} MiB)"


def _whois_too_large(
    siemplify: Any, item: Enrichment, kind: str, exc: ResponseTooLarge, index: int, *, inherited: bool = False
) -> None:
    """The entity is done with what arrived before the cap (``exc.head``: an IP's range and provider, a
    domain's whole current record), ``too_large`` and the note. ``found`` is proven only by a received current record
    (a domain's ``whois[]``); otherwise it is unknown (``None``) and the entity's earlier value is kept."""
    siemplify.LOGGER.warn(WHOIS_TOO_LARGE_LOG.format(exc.cap_bytes // (1024 * 1024), index + 1))
    item.too_large = True
    if inherited:
        # An IP inside a remembered range is not asked, and the parent's range and provider
        # are not written onto it - the host may have a more specific record of its own. Its earlier values are kept.
        item.whois, item.found = {}, None
        item.notes.append(WHOIS_INSIDE_TOO_LARGE.format(exc.cap_bytes // (1024 * 1024)))
        item.done = True
        return
    item.whois = trim_whois(kind, exc.head) if exc.head else {}
    item.found = True if kind == WHOIS_DOMAIN and whois_found(item.whois) else None
    item.notes.append(WHOIS_TOO_LARGE.format(exc.cap_bytes // (1024 * 1024)))
    item.done = True


def _too_large_of(exc: BaseException) -> ResponseTooLarge | None:
    """The size cap's exception, raised directly or wrapped by the SDK (never a deadline stop: actions set none)."""
    for candidate in (exc, getattr(exc, "error", None), exc.__cause__, exc.__context__):
        if isinstance(candidate, ResponseTooLarge) and candidate.reason == "size":
            return candidate
    return None


def _whois_entities(siemplify: Any, poller: Any, items: list[Enrichment], deadline: float | None) -> None:
    """``Get WHOIS``: ``utils/graph/<kind>`` per entity, trimmed by core/whois.py. A domain entity is reduced to
    its registrable domain (``_registrable_domain``; the 404-trust rule lives in ``_graph_domain``). An IP never
    answers 404 - an unknown or invalid IP is a 200 with every value empty - so a 404 on
    ``utils/graph/ip`` is the route missing at this API URL and propagates as the lookup-404 failure.
    A classified 400 is per entity. An answer over the ``utils/graph`` cap is per entity too, and an IP
    inside a range already found too large is not asked again in the run."""
    state = {"proven": False}
    started = _clock()
    budget = (deadline - started) if deadline is not None else None
    too_large_ranges: list[tuple[Any, Any, ResponseTooLarge]] = []  # (start, end, the cap's exception)
    for index, item in enumerate(items):
        if _time_is_up(deadline, index):
            break
        reason = _unsupported_reason(item.kind, item.value)
        if reason:
            item.notes.append(f"not looked up: {reason}")
            item.done = True
            continue
        kind = WHOIS_IP if item.kind == KIND_IP else WHOIS_DOMAIN
        if kind == WHOIS_IP:
            known = next((exc for start, end, exc in too_large_ranges if _in_range(item.value, start, end)), None)
            if known is not None:
                item.queried = True
                _whois_too_large(siemplify, item, kind, known, index, inherited=True)
                continue
            if index > 0 and budget is not None and deadline - _clock() < min(GRAPH_CALL_ALLOWANCE, budget / 2):
                item.pending_reason = WHOIS_ALLOWANCE_WHY
                item.notes.append(WHOIS_ALLOWANCE_WHY)
                continue
        item.queried = True
        try:
            if kind == WHOIS_IP:
                try:
                    body = poller.graph_ip_search(
                        item.value
                    )  # the library's method: the same GET utils/graph/ip?ip=<value>, through send_request
                except NotFoundException:
                    raise IntegrationError(
                        GRAPH_IP_NOT_FOUND, status=404
                    ) from None  # never "unknown IP": the route is missing
                state["proven"] = True
                whois_domain, note = None, None
            else:
                body, whois_domain, note = _registrable_domain(
                    poller, item.value, state, _slice(deadline, len(items) - index)
                )
        except _SliceSpent:
            siemplify.LOGGER.warn(WHOIS_BUDGET_WHY)
            item.pending_reason = WHOIS_BUDGET_WHY
            item.notes.append(WHOIS_BUDGET_WHY)
            continue
        except NotFoundException:
            raise  # the probe's own 404: the API URL
        except Exception as exc:  # noqa: BLE001 - classified; a 400 and the size cap are per-entity
            too_large = _too_large_of(exc)
            if too_large is not None:
                state["proven"] = True  # the headers answered: the route and URL are proven
                _whois_too_large(siemplify, item, kind, too_large, index)
                candidate = getattr(too_large, "candidate", None)
                if kind == WHOIS_DOMAIN and isinstance(candidate, str):
                    item.whois_domain = candidate
                    if candidate != item.value:
                        item.notes.append(f"WHOIS is per registered domain: looked up {candidate}")
                head = too_large.head
                if kind == WHOIS_IP and head.get("start") and head.get("end"):
                    too_large_ranges.append((head["start"], head["end"], too_large))
                continue
            failure = classify(exc)
            if failure is None or failure.status != 400:
                raise
            # One value the route cannot parse: the entity stays pending with a fixed text, the run goes on. The
            # server's body (ciaops quotes it as "Server said: ...", and live it echoes the value) is not repeated.
            siemplify.LOGGER.warn(WHOIS_400_WHY)
            item.pending_reason = WHOIS_400_WHY
            item.notes.append(WHOIS_400_WHY)
            state["proven"] = True  # the route answered: a later domain 404 is "no record"
            continue
        if body is None:
            item.notes.append(note or WHOIS_NOT_FOUND_NOTE)
            item.done = True
            continue
        item.whois = trim_whois(kind, body)
        item.found = whois_found(item.whois)
        item.whois_domain = whois_domain
        if whois_domain and whois_domain != item.value:
            item.notes.append(f"WHOIS is per registered domain: looked up {whois_domain}")
        item.done = True


def _cve_rank(record: Any, value: str) -> int:
    """2 when the record *is* the CVE, 1 when it lists it (``cveList`` / ``epss.cve``), else 0."""
    if not isinstance(record, dict):
        return 0
    if str(record.get("id") or "").upper() == value:
        return 2
    listed = (
        [str(c).upper() for c in record["cveList"] if isinstance(c, str)]
        if isinstance(record.get("cveList"), list)
        else []
    )
    if value in listed or str(get_path(record, "epss.cve") or "").upper() == value:
        return 1
    return 0


def _enrich_cves(poller: Any, items: list[Enrichment], max_records: int, deadline: float | None, *, mask: bool) -> None:
    for index, item in enumerate(items):
        if _time_is_up(deadline, index):
            break
        item.queried = True
        records = _pull(
            poller, VULNERABILITY_COLLECTION, f'"{item.value}"', max_records, mask=mask, deadline=deadline
        ).records
        if max((_cve_rank(r, item.value) for r in records), default=0) < 2:
            # The own record is not on the page: it sits past `Max records` of bulletins listing a
            # widely-cited CVE, or the bare q="CVE-…" form found nothing (the unverified form).
            # One exact lookup (the documented q=id:"…" form) fetches it; it goes first in `records`.
            own = [
                r
                for r in _pull(
                    poller, VULNERABILITY_COLLECTION, f'id:"{item.value}"', 1, mask=mask, deadline=deadline
                ).records
                if _cve_rank(r, item.value) == 2
            ]
            if own:
                own_ids = {_record_key(r) for r in own}
                records = (own + [r for r in records if _record_key(r) not in own_ids])[:max_records]
        if not records:
            item.done = True
            continue
        item.found = True
        item.collections[VULNERABILITY_COLLECTION] = len(records)
        item.records[VULNERABILITY_COLLECTION] = records
        # The verdict comes from the CVE's own record; vendor bulletins and scanner plugins that
        # merely list the CVE must not lend it their (higher) CVSS or their title - and records that
        # do not name it anywhere (a text match) lend it nothing at all.
        best_rank = max((_cve_rank(r, item.value) for r in records), default=0)
        primary = (
            [r for r in records if isinstance(r, dict) and _cve_rank(r, item.value) == best_rank] if best_rank else []
        )
        if best_rank == 1:
            item.notes.append("no record with id = the CVE: score and title taken from the records listing it")
        elif best_rank == 0:
            item.notes.append("no record names the CVE in id, cveList or epss.cve: no score derived")
        best: float | None = None
        for record in primary:
            for path in ("mergedCvss", "extCvss.base", "cvss.score"):
                value = get_path(record, path)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    best = value if best is None else max(best, value)
                    break
            if "title" not in item.context and isinstance(record.get("title"), str) and record["title"]:
                item.context["title"] = record["title"]
            epss = get_path(record, "epss.epss")
            if isinstance(epss, (int, float)) and not isinstance(epss, bool):
                item.context["epss"] = max(item.context.get("epss") or 0, epss)
            if record.get("hasExploit") is True:
                item.context["has_exploit"] = True
            item.context["last_seen"] = _latest(item.context.get("last_seen"), record.get("dateLastSeen"))
        item.portal_link = _portal_link(primary) or next(
            (r["href"] for r in primary if isinstance(r.get("href"), str) and r["href"]), None
        )
        item.score = derived_from_cvss(best) if primary else NO_SCORE
        item.done = True


def enrich(
    siemplify: Any,
    poller: Any,
    action: str,
    items: list[Enrichment],
    *,
    max_records: int,
    mask: bool = MASK_DEFAULT,
    deadline: float | None = None,
    collections: set[str] | None = None,
    search_tag: str | None = None,
    search_run: SearchRun | None = None,
) -> None:
    """Fill ``items`` in place; each one completed is marked ``done``. Raises the SDK/API error
    for the caller to classify - after marking what was completed before it."""
    if not items:
        return
    if action == ACTION_IOC:
        _enrich_iocs(poller, items, max_records, deadline)
    elif action == ACTION_SCORE:
        _score_entities(siemplify, poller, items)
    elif action == ACTION_EMAIL:
        _enrich_emails(siemplify, poller, items, max_records, mask=mask, deadline=deadline, collections=collections)
    elif action == ACTION_CVE:
        _enrich_cves(poller, items, max_records, deadline, mask=mask)
    elif action == ACTION_SEARCH:
        _search_entities(
            siemplify,
            poller,
            items,
            max_records,
            mask=mask,
            deadline=deadline,
            collections=collections,
            search_tag=search_tag,
            run=search_run,
        )
    elif action == ACTION_WHOIS:
        _whois_entities(siemplify, poller, items, deadline)
    else:
        raise ValueError(f"unknown enrichment action {action!r}")


# -- write-back -----------------------------------------------------------------------------


NO_INTELLIGENCE = ": Group-IB has no intelligence on it"
NOT_SENT = "not sent to Group-IB: there is no intelligence on it"
SKIPPED_INSIGHT = "Group-IB TI: {} was not looked up - {}."


def skip_reason(item: Enrichment) -> str | None:
    """Why a finished entity was never sent to Group-IB, in the lookups' own words; ``None`` when it was looked up.
    An internal address or host name is skipped by every IoC action; Get Risk Score also skips what the scoring
    routes do not take (an IPv6 address)."""
    if not item.done or item.queried:
        return None
    reason = _unsupported_reason(item.kind, item.value)
    if not reason and item.action == ACTION_SCORE and item.score.source == SOURCE_NONE:
        reason = item.score.note
    return reason or None


def skip_words(reason: str, *, in_message: bool) -> str:
    """``reason`` for the reader: the run's message puts "not sent" in brackets, the insight in the sentence."""
    if not reason.endswith(NO_INTELLIGENCE):
        return reason
    what = reason[: -len(NO_INTELLIGENCE)]
    return f"{what} ({NOT_SENT})" if in_message else f"{what}, {NOT_SENT}"


def already_told(entity: Any, reason: str) -> bool:
    """Has a Group-IB action already left this reason on the entity? Enrich IoC, Get Risk Score and Get WHOIS write it
    into their notes, so the first of them to reach the entity explains it and the others - and a re-run - stay quiet.
    (Search TI writes nothing onto the entity: its own re-run cannot know.)"""
    props = entity.additional_properties if isinstance(entity.additional_properties, dict) else {}
    return any(str(key).startswith("GIB_TI_") and reason in str(value) for key, value in props.items())


def skipped_insight(item: Enrichment, reason: str) -> str:
    label = f"{KIND_LABELS.get(item.kind, item.kind)} {item.value}"
    return SKIPPED_INSIGHT.format(label, skip_words(reason, in_message=False).rstrip("."))[:INSIGHT_CAP]


PENDING_INSIGHT = (
    "Group-IB TI: the lookup of {} was not completed in this run, so it has no verdict: {}. Run the action again."
)
PENDING_HELD_INSIGHT = (
    "Group-IB TI: the lookup of {} was not completed in this run; the earlier verdict on the entity "
    "is kept: {}. Run the action again."
)
PENDING_NO_REASON = "the run stopped before it finished (see the action's output message)"


def pending_insight(item: Enrichment) -> str:
    """``Search Compromised Email``: the insight of an address whose lookup was started and stayed pending - without
    it the case shows nothing, as if the action had not run. The reason is the run's own (fixed words, collection
    names, HTTP classes); no verdict and no property is written. An entity that carries an earlier found verdict is
    told that verdict stands."""
    reason = (item.pending_reason or PENDING_NO_REASON).rstrip(". ")
    # A held entity's reason starts with the same words the sentence already says, and may hold an empty "()".
    if reason.startswith(EARLIER_KEPT):
        reason = reason.removeprefix(EARLIER_KEPT).strip()
        if reason.startswith("(") and reason.endswith(")"):
            reason = reason[1:-1].strip()  # the one pair that wrapped it; the reason's own parentheses stay
    reason = reason or "this run was incomplete"
    for ending in (" - re-run", ": not searched"):
        reason = reason.removesuffix(ending)
    label = f"{KIND_LABELS.get(item.kind, item.kind)} {item.value}"
    # An earlier found verdict is still on the entity, whether or not this run found anything: never "no verdict".
    kept = item.held or item.earlier_verdict
    return (PENDING_HELD_INSIGHT if kept else PENDING_INSIGHT).format(label, reason)[:INSIGHT_CAP]


def apply_to_entity(siemplify: Any, entity: Any, item: Enrichment, *, create_insight: bool) -> None:
    """Write the verdict onto the case entity; the caller sends ``update_entities`` once."""
    props = entity.additional_properties if isinstance(entity.additional_properties, dict) else {}
    new = item.properties()
    if item.too_large:
        # A too-large WHOIS answer is "we do not know", not "no record" - what arrived is written, the
        # earlier values of the rest stay (an empty `found` never replaces an earlier one).
        if new.get(item.prefix + "found") == "" and props.get(item.prefix + "found"):
            del new[item.prefix + "found"]
    else:
        # A re-run replaces this action's previous verdict wholesale (a malware name from last month must
        # not survive next to today's "not found") - and touches no other action's prefix.
        for key in [k for k in props if str(k).startswith(item.prefix)]:
            del props[key]
    props.update(new)
    entity.additional_properties = props
    entity.is_enriched = True
    if item.is_suspicious:
        entity.is_suspicious = True
    # An insight for every entity the action looked up, whatever the outcome - conditions belong to
    # the playbook (`GIB_TI_*_is_suspicious`). The threshold decides the flag above, never the insight.
    text = item.insight() if create_insight else None
    if text:
        siemplify.add_entity_insight(entity, text, triggered_by=Config.PROVIDER_NAME)
    # The SDK titles the JSON with the entity type - without it the title ends in "_None".
    siemplify.result.add_entity_json(entity.identifier, item.as_dict(include_records=False), entity.entity_type)


# -- the actions -----------------------------------------------------------------------------

PARAM_THRESHOLD = "Suspicious threshold"
PARAM_INSIGHT = "Create insight"
PARAM_MAX_RECORDS = "Max records"
# The actions that apply core/masking.py and so carry the switch.
MASK_ACTIONS = (ACTION_EMAIL, ACTION_SEARCH, ACTION_CVE)
PARAM_COLLECTIONS = "Collections"
PARAM_SEARCH_TAG = "Search tag"
PARAM_GLOBAL_SEARCH = "Also ask global search"  # /search is off by default
MAX_RECORDS_DEFAULT = 10
MAX_RECORDS_CAP = 500
_SKIP_LABEL = {
    ACTION_IOC: "an IoC (IP, domain, URL or hash)",
    ACTION_SCORE: "an IP, domain or URL",
    ACTION_EMAIL: "an e-mail address",
    ACTION_CVE: "a CVE",
    ACTION_SEARCH: "an IoC (IP, domain, URL or hash)",
    ACTION_WHOIS: "an IP or a domain",
}
# What an action's run history calls what it produced per entity.
_NOUN = {ACTION_SEARCH: "result", ACTION_WHOIS: "result"}


def _collections_param(siemplify: Any, allowed: Iterable[str]) -> set[str] | None:
    """The ``Collections`` parameter: empty = every collection ``/search`` names that the action pulls by
    default; else a comma-separated list of slugs (legacy ``/search`` slugs accepted) among ``allowed``.
    An unknown slug is a bad parameter, named with the allowed list."""
    raw = siemplify.extract_action_param(param_name=PARAM_COLLECTIONS, print_value=True)
    wanted = [part.strip() for part in str(raw or "").split(",") if part.strip()]
    if not wanted:
        return None
    allowed = set(allowed)
    chosen = {SEARCH_SLUGS.get(slug, slug) for slug in wanted}
    unknown = sorted(slug for slug in chosen if slug not in allowed)
    if unknown:
        raise ValueError(
            "{} names collection(s) this action cannot search: {}. Allowed: {}.".format(
                PARAM_COLLECTIONS, ", ".join(unknown), ", ".join(sorted(allowed))
            )
        )
    return chosen


def _int_param(siemplify: Any, name: str, default: int, low: int, high: int) -> int:
    # The default goes to the SDK (as text, the parameter's type), so its line reads "used default_value
    # 60", not None.
    raw = siemplify.extract_action_param(param_name=name, default_value=str(default), print_value=True)
    text = str(raw).strip() if raw is not None else ""
    if not text:
        return default
    try:
        value = int(text)
    except ValueError:
        raise ValueError(f"{name} must be a whole number between {low} and {high}, got {raw!r}") from None
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}, got {value}")
    return value


def run_enrichment_action(action: str, script_name: str) -> None:
    """Body of every action over this module: parameters, lookups / scoring / search, write-back,
    result, end. ``Search TI`` writes nothing to the entity; ``Get WHOIS`` has no score."""

    siemplify = SiemplifyAction()
    siemplify.script_name = script_name
    scoring = action == ACTION_SCORE
    search = action == ACTION_SEARCH
    scored = action in SCORED_ACTIONS
    noun = _NOUN.get(action, "verdict")

    items: list[Enrichment] = []
    skipped: list[str] = []

    def result_json() -> dict[str, Any]:
        done = [i for i in items if i.done]
        summary: dict[str, Any] = {"entity_type": action, "total": len(items) + len(skipped)}
        # A value that was never sent (a private or IPv6 address, an internal name) is finished, but it was not
        # scored or enriched: it is counted in `not_looked_up`, as the output message says it.
        unsent = sum(1 for i in done if not i.queried and i.score.source != SOURCE_UNAVAILABLE)
        if scoring:
            # `scored` = entities the API was asked about and answered for (a 0 or a "no score for this value"
            # counts: it is an answer); `unavailable` = entities whose route refused after another answered, or
            # whose answered entry had no integer riskScore (API drift).
            summary["scored"] = sum(1 for i in done if i.queried and i.score.source != SOURCE_UNAVAILABLE)
            summary["unavailable"] = sum(1 for i in done if i.score.source == SOURCE_UNAVAILABLE)
            summary["not_looked_up"] = unsent
        elif search:
            summary.update({"searched": sum(1 for i in done if i.queried), "found": sum(1 for i in done if i.found)})
        elif action == ACTION_WHOIS:
            summary.update({"looked_up": sum(1 for i in done if i.queried), "found": sum(1 for i in done if i.found)})
        elif action == ACTION_IOC:
            summary.update({
                "enriched": sum(1 for i in done if i.queried),
                "found": sum(1 for i in done if i.found),
                "not_looked_up": sum(1 for i in done if not i.queried),
            })
        else:
            summary.update({"enriched": len(done), "found": sum(1 for i in done if i.found)})
        if scored:
            summary["suspicious"] = sum(1 for i in done if i.is_suspicious)
        summary.update({"skipped": skipped, "pending": [i.entity for i in items if not i.done]})
        # A held entity (pending over an earlier verdict) still shows what was found.
        return {"entities": [i.as_dict() for i in items if i.done or i.held], "summary": summary}

    def trim_if_oversized() -> None:
        """The platform fails a run whose JSON output (entity JSONs + JsonResult) exceeds
        `max_json_result_size` MB and returns no JSON at all: drop the records first. Runs before the
        write-back so the note reaches the entity too."""
        cap_mb = getattr(siemplify, "max_json_result_size", 15) or 15
        budget = cap_mb * 1_048_576 * RESULT_SIZE_SHARE
        # The SDK stores each JSON as a string and measures json.dumps of the whole: every quote and
        # backslash is escaped twice. Measure the same way, or escape-heavy bodies slip past.
        as_the_sdk = lambda part: len(json.dumps(json.dumps(part)))  # noqa: E731
        entity_jsons = sum(as_the_sdk(i.as_dict(include_records=False)) for i in items if i.done or i.held)
        total = as_the_sdk(result_json()) + entity_jsons
        if total <= budget:
            return
        # Largest records first: with records unmasked by default one leak or forum
        # body can fill the budget, and dropping every record of every entity would lose the very data the default
        # is for. Each record is counted once: the entity JSONs are measured without records
        # (counting one twice would stop after half the excess and the fallback below would then empty every result).
        # The
        # estimate is checked below.
        ranked = sorted(
            (
                (as_the_sdk(record), item, slug, record)
                for item in items
                if item.done or item.held
                for slug, rows in item.records.items()
                for record in rows
            ),
            key=lambda row: row[0],
            reverse=True,
        )
        # One note per entity lands in both its result entry and its entity JSON: reserve it inside the budget.
        note_cost = 2 * (as_the_sdk(DROP_NOTE.format(99999)) + 4)
        dropped: dict[int, int] = {}
        for index in _plan_drops([(size, id(item)) for size, item, _, _ in ranked], total, budget, note_cost):
            _, item, slug, record = ranked[index]
            item.records[slug] = [r for r in item.records[slug] if r is not record]
            dropped[id(item)] = dropped.get(id(item), 0) + 1
        for item in items:
            if dropped.get(id(item)):
                item.notes.append(DROP_NOTE.format(dropped[id(item)]))
        if dropped:
            siemplify.LOGGER.warn(
                "Result JSON would exceed the platform's size limit: {} record(s) omitted, largest first".format(
                    sum(dropped.values())
                )
            )
        if (
            as_the_sdk(result_json())
            + sum(as_the_sdk(i.as_dict(include_records=False)) for i in items if i.done or i.held)
            > budget
        ):
            for item in items:
                if (item.done or item.held) and item.records:
                    item.records = {}
                    item.notes.append("records omitted: the result would exceed the platform's JSON size limit")
            siemplify.LOGGER.warn("Result JSON would exceed the platform's size limit: records omitted, verdicts kept")

    def finish(output_message: str, result_value: bool, status: str) -> None:
        siemplify.result.add_result_json(result_json())
        siemplify.end(output_message, result_value=result_value, execution_state=status)

    def describe_pending(pending: list[Enrichment]) -> str:
        counts: dict[str, int] = {}
        for item in pending:
            reason = item.pending_reason or "not started within the time budget"
            counts[reason] = counts.get(reason, 0) + 1
        return "; ".join(f"{n} {'entity' if n == 1 else 'entities'}: {reason}" for reason, n in counts.items())

    # Parameters and set-up: an exception here is a bad parameter (`_int_param`, the SDK's own
    # bool/int check) or a missing credential, and is reported as such. An exception later, inside
    # the lookups, is classified - or is a bug and propagates as one.
    try:
        threshold = (
            _int_param(siemplify, PARAM_THRESHOLD, DEFAULT_SUSPICIOUS_THRESHOLD, 1, 100)
            if scored
            else DEFAULT_SUSPICIOUS_THRESHOLD
        )
        max_records = (
            _int_param(siemplify, PARAM_MAX_RECORDS, MAX_RECORDS_DEFAULT, 1, MAX_RECORDS_CAP)
            if action in RECORD_ACTIONS
            else MAX_RECORDS_DEFAULT
        )
        create_insight = (
            siemplify.extract_action_param(
                param_name=PARAM_INSIGHT, default_value=True, input_type=bool, print_value=True
            )
            if scored or action in (ACTION_WHOIS, ACTION_SEARCH)  # Get WHOIS and Search TI have the parameter too
            else False
        )
        mask = False
        collections = None
        search_tag = None
        search_run = SearchRun()
        if action in MASK_ACTIONS:
            # Off by default: the data is the customer's own; on applies core/masking.py.
            mask = siemplify.extract_action_param(
                param_name=PARAM_MASK, default_value=MASK_DEFAULT, input_type=bool, print_value=False
            )
            siemplify.LOGGER.info("{}: {}".format(PARAM_MASK, "on" if mask else "off"))
        if action in (ACTION_EMAIL, ACTION_SEARCH):
            collections = _collections_param(siemplify, FEED_LIMITS if search else CASE_COLLECTIONS)
        if search:
            search_run.ask_global = bool(
                siemplify.extract_action_param(
                    param_name=PARAM_GLOBAL_SEARCH, default_value=False, input_type=bool, print_value=True
                )
            )
            search_tag = (
                siemplify.extract_action_param(param_name=PARAM_SEARCH_TAG, print_value=True) or ""
            ).strip() or None
            if search_tag and (collections is None or len(collections) != 1):
                # Field names are per feed: a run-wide tag answers 500 on darkweb/forums and a silent 0 on others.
                raise ValueError(
                    f"{PARAM_SEARCH_TAG} needs exactly one collection in {PARAM_COLLECTIONS} (field names differ per "
                    f"feed); "
                    f"got {len(collections or ())} collection(s)."
                )

        targets: list[tuple[Any, Enrichment]] = []
        for entity in siemplify.target_entities:
            identifier = original_identifier(entity)
            kind = kind_of(entity.entity_type, ACTION_KINDS[action])
            value = detect(kind, identifier) if kind else None
            if value is None:
                skipped.append(identifier)
                continue
            item = Enrichment(identifier, value, kind, threshold, action=action)
            if action == ACTION_EMAIL:
                # An incomplete run must not overwrite an earlier *found* verdict; an earlier
                # not-found (or none) never blocks writing a find.
                props = entity.additional_properties or {}
                item.earlier_verdict = str(props.get(PREFIX_EMAIL + "found", "")).strip().lower() == "true"
                earlier = {c.strip() for c in str(props.get(PREFIX_EMAIL + "collections", "")).split(",")}
                item.earlier_bare_only = bool(earlier & BARE_ONLY_COLLECTIONS)
            targets.append((entity, item))
        # Log the type and count only - never the identifiers.
        siemplify.LOGGER.info("{} entities for {}, {} skipped".format(len(targets), script_name, len(skipped)))
        items = [item for _, item in targets]
        connector = GIBConnector(siemplify)
        poller = connector.init_action_poller()
    except Exception as exc:  # noqa: BLE001 - set-up only: parameters and credentials, no API call
        # The message goes to run history; the stack goes to the log only, so a bug here is diagnosable.
        siemplify.LOGGER.error("{}\n{}".format(exc, traceback.format_exc()))
        finish(str(exc), False, EXECUTION_STATE_FAILED)
        return

    failure_message = None
    # Computed once - recomputing it later ("now + 0.6 x what is left") never expires.
    lookup_deadline = action_deadline(siemplify)
    try:
        enrich(
            siemplify,
            poller,
            action,
            items,
            max_records=max_records,
            mask=mask,
            deadline=lookup_deadline,
            collections=collections,
            search_tag=search_tag,
            search_run=search_run,
        )
    except NotFoundException:
        # A lookup route answering 404 (ioc/primary, osi/vulnerability - the exact id: form included -
        # /search, the WHOIS probe): the API URL is wrong or a proxy strips its path. A 404 from a
        # *scoring* route is tolerated inside _api_scores, one from a collection after /search
        # answered inside _pull_tolerant, one from utils/graph on a proven URL inside _whois_entities.
        failure_message = (
            "Group-IB API answered HTTP 404 for a lookup route: the API URL is wrong or a proxy strips "
            "its path. Check the API URL (it must end with /api/v2/)."
        )
        siemplify.LOGGER.error(failure_message)
    except Exception as exc:  # noqa: BLE001 - only API/SDK failures are translated, see classify()
        failure = classify(exc)
        if failure is None:
            raise
        failure_message = failure.action_message
        if failure.status == 403 and action in LICENSED_LOOKUP_ACTIONS:
            # A lookup route's 403 is either the key or a missing grant (ioc/primary and
            # osi/vulnerability are licensed separately); nothing earlier in the run proved the key.
            failure_message += (
                " Or the collection this action reads is not granted to this account - Ping lists the "
                "granted collections."
            )
        elif failure.status == 403 and action == ACTION_WHOIS:
            # utils/graph is an entry of user/granted_collections too; Ping's result
            # lists every granted entry under granted_collections.
            failure_message += (
                " Or utils/graph (the WHOIS route) is not granted to this account - Ping's result lists "
                "the granted entries."
            )
        elif failure.status in (401, 403) and search:
            # The grant read (or a target answering 401) - the key, the allow-list, or the account-wide
            # block the API answers after a burst of requests.
            failure_message += (
                " Or a temporary account-wide block after many requests - wait a few minutes and run the action again."
            )
        siemplify.LOGGER.error("{}: {}".format(type(failure).__name__, failure_message))

    # Write back every completed verdict - also after a failure or when the time budget ran out,
    # so a run never throws away what it already learned. Search TI is a pivot: its results stay in
    # the result JSON (per entity and as a whole) and nothing is written onto the entity.
    trim_if_oversized()
    # The grant list was read once, before the first lookup - it classifies a 403 and decides which
    # collections /search named may be shown in an insight (unreadable = fail closed).
    granted, grant_failed = search_run.granted, search_run.grant_failed or search_run.granted is None
    hosts = insight_hosts(connector.api_url)
    for item in items:
        item.link_hosts = frozenset(hosts)
    updated = []
    for entity, item in targets:
        if not item.done:
            if action == ACTION_EMAIL and create_insight and item.queried:
                siemplify.add_entity_insight(entity, pending_insight(item), triggered_by=Config.PROVIDER_NAME)
            continue
        # A value that was never sent gets one insight saying why - before this action's own notes land on the entity.
        why_skipped = skip_reason(item)
        if why_skipped and create_insight and not already_told(entity, why_skipped):
            siemplify.add_entity_insight(entity, skipped_insight(item, why_skipped), triggered_by=Config.PROVIDER_NAME)
        if search:
            siemplify.result.add_entity_json(entity.identifier, item.as_dict(include_records=False), entity.entity_type)
            text = (
                search_insight(item, granted=granted, grant_failed=grant_failed, hosts=frozenset(hosts))
                if create_insight
                else None
            )
            if text:
                siemplify.add_entity_insight(entity, text, triggered_by=Config.PROVIDER_NAME)
        else:
            apply_to_entity(siemplify, entity, item, create_insight=create_insight)
            updated.append(entity)
    if updated:
        siemplify.update_entities(updated)

    done = [i for i in items if i.done]
    pending = [i for i in items if not i.done]
    found = [i for i in done if i.found]
    flagged = [i for i in done if i.is_suspicious]
    # The result says whether the action did what it is for: at least one entity scored (Get Risk Score), at least
    # one found (the others). Whether a scored entity is suspicious is in the result and on the entity.
    scored_items = [i for i in done if i.queried and i.score.source != SOURCE_UNAVAILABLE]
    result_value = bool(scored_items) if scoring else bool(found)
    if failure_message:
        output_message = failure_message
        if done and search:
            output_message += " Results for {} of {} entities were kept".format(len(done), len(items))
        elif done:
            output_message += " {} for {} of {} {}entities were written before the failure".format(
                noun.capitalize() + "s", len(done), len(items), entity_word(action)
            )
        if done:
            output_message += "; run the action again for the rest." if pending else "."
        elif items:
            output_message += " No {}s were {}; run the action again.".format(noun, "kept" if search else "written")
        finish(output_message, result_value, EXECUTION_STATE_FAILED)
        return
    looked_up = [i for i in items if i.queried]
    if search and looked_up and all(i.pending_reason == NOTHING_AVAILABLE_WHY for i in looked_up):
        # Every looked-up entity found its whole list refused - a licence (or API URL) condition of the run.
        siemplify.LOGGER.error(SEARCH_NOTHING_AVAILABLE)
        finish(SEARCH_NOTHING_AVAILABLE, False, EXECUTION_STATE_FAILED)
        return
    if (
        search
        and looked_up
        and any(i.unexamined for i in looked_up)
        and all(i.unexamined or i.scoped_only_failed or i.pending_reason == NOTHING_AVAILABLE_WHY for i in looked_up)
    ):
        # Every looked-up entity examined nothing - the scoped collection failed and the rest of the list refused.
        named = ", ".join(dict.fromkeys(i.unexamined[0] for i in looked_up if i.unexamined))
        classes = ", ".join(
            sorted({c for i in looked_up for c in (i.unexamined or i.scoped_only_failed or ("", ()))[1]})
        )
        message = SEARCH_UNEXAMINED.format(named, classes)
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    if (
        search
        and looked_up
        and all(i.scoped_only_failed or i.pending_reason == NOTHING_AVAILABLE_WHY for i in looked_up)
    ):
        # Every looked-up entity had the scoped collection alone on its list and its request failed.
        named = ", ".join(dict.fromkeys(i.scoped_only_failed[0] for i in looked_up if i.scoped_only_failed))
        classes = ", ".join(sorted({c for i in looked_up if i.scoped_only_failed for c in i.scoped_only_failed[1]}))
        message = SEARCH_SCOPED_FAILED.format(named, classes)
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    if items and not done:
        # Every entity ended without a verdict (the only e-mail's domain pages past its slice of the
        # time budget, a scoring 400 for the only batch, the only collection /search named refused...):
        # a run that concluded nothing must never look like "nothing found".
        advice = (
            "A batch the server rejects every time holds one value it cannot parse; check the values listed in "
            "summary.pending."
            if scoring
            # A late /search or a held verdict is not cured by a smaller Max records - a re-run is.
            else (
                "Run the action again: Group-IB /search stops at about 50 s and a cold breach-DB lookup often fails "
                "the first time; a warm "
                "repeat answers in under a second."
                if any(i.search_incomplete is not None or i.held for i in pending)
                else "Run the action again; an entity whose lookup is cut every time needs a run of its own with a "
                "smaller Max records."
            )
        )
        finish(
            "No entity reached a {} (all {} listed in summary.pending): {}. {}".format(
                noun, len(pending), describe_pending(pending), advice
            ),
            False,
            EXECUTION_STATE_FAILED,
        )
        return

    total = len(items) + len(skipped)
    if scoring:
        # A value that was never sent is not "scored": it is named below with its reason.
        output_message = "Scored {} of {} entities ({} suspicious at threshold {}).".format(
            len(scored_items), total, len(flagged), threshold
        )
    elif search:
        output_message = "Searched {} of {} entities ({} found in Group-IB TI).".format(
            sum(1 for i in done if i.queried), total, len(found)
        )
    elif action == ACTION_WHOIS:
        output_message = "Looked up {} of {} entities ({} found).".format(
            sum(1 for i in done if i.queried), total, len(found)
        )
        too_large = sum(1 for i in done if i.too_large)
        if too_large:  # visible in run history, not only in the notes
            output_message += (
                " {} {}: WHOIS record too large (over the utils/graph cap) - only the part before the "
                "registry history was read."
            ).format(too_large, "entity" if too_large == 1 else "entities")
    else:
        # Only what was looked up counts as enriched; what was not is named below.
        output_message = (
            "Enriched {} of {} {}entities ({} found in Group-IB TI, {} suspicious at threshold {}).".format(
                sum(1 for i in done if i.queried),
                total,
                entity_word(action),
                len(found),
                len(flagged),
                threshold,
            )
        )
    not_looked_up: dict[str, int] = {}
    for item in done:
        reason = skip_reason(item)
        if reason:
            not_looked_up[reason] = not_looked_up.get(reason, 0) + 1
    for reason, n in not_looked_up.items():
        output_message += " {} {} not looked up: {}.".format(
            n, "entity" if n == 1 else "entities", skip_words(reason, in_message=True).rstrip(".")
        )
    if pending:
        output_message += (
            " {} entities have no {} this run (listed in summary.pending): {} - run the action again for them.".format(
                len(pending), noun, describe_pending(pending)
            )
        )
    if flagged:
        output_message += " Suspicious: " + ", ".join(
            f"{i.value} ({i.score.value}, {i.score.classification})" for i in flagged
        )
    refused: dict[tuple[str, int, bool], int] = {}
    for item in done:
        if item.scoring_refused:
            key = (
                "scoring/ip" if item.kind == KIND_IP else "scoring/domain",
                item.scoring_refused,
                item.scoring_transient,
            )
            refused[key] = refused.get(key, 0) + 1
    # Not "no data": the scoring route refused. Say so in the run, with what to check - and only
    # point at grants / the API URL when this route had not answered in the run (else it is transient).
    permanent = [(k, n) for k, n in refused.items() if not k[2]]
    transient = [(k, n) for k, n in refused.items() if k[2]]
    if permanent:
        output_message += " " + "; ".join(
            f"{route} answered HTTP {status}: {n} entities got no API score" for (route, status, _), n in permanent
        )
        output_message += " - check the account's grants (403) or the API URL (404)."
    if transient:
        output_message += " " + "; ".join(
            f"{route} answered HTTP {status} after an earlier batch had answered: {n} entities got no API score"
            for (route, status, _), n in transient
        )
        output_message += " - likely transient; re-run the action for them."
    # API drift: entries answered without an integer riskScore. Named in run history, not only in the
    # log - a drift that lasts would otherwise flip every entity to Unknown on green runs.
    malformed: dict[str, int] = {}
    for i in done:
        if i.score.source == SOURCE_UNAVAILABLE and i.score.note and "unexpected shape" in i.score.note:
            route = i.score.note.split(" answered")[0]
            malformed[route] = malformed.get(route, 0) + 1
    for route, n in malformed.items():
        output_message += (
            " {} answered {} entr{} of unexpected shape (the API may have changed): those entities got no API score."
        ).format(route, n, "y" if n == 1 else "ies")
    denied_pulls = sum(
        1
        for i in done
        for n in i.notes
        if n.endswith((NOT_SEARCHED, NOT_FULLY_SEARCHED))
        or NOT_SEARCHED + " - re-run" in n
        or NOT_FULLY_SEARCHED + " - re-run" in n
    )
    if denied_pulls:
        output_message += (
            " {} collection pull(s) could not be searched (HTTP 403 - {}; HTTP 404 - {}; HTTP 400 - a first-page 400 "
            "is retried once when the budget allows "
            "(compromised/breacheddb up to three attempts, each started only with 65 s left in the entity's time "
            "budget), "
            "a later-page one keeps the pages read - {}; HTTP 5xx or a dropped connection - the SDK's retries are "
            "spent, re-run; "
            "page cap - {} pages of token matches without a record carrying the value whole, the collection is not "
            "fully searched; "
            "time budget - the entity's share of the run's time ran out before or during the collection's request (no "
            "retry starts past it), re-run); "
            "see the entities' notes."
        ).format(denied_pulls, REFUSED_WHY, NOT_AVAILABLE_WHY, COLD_QUERY_WHY, FILTERED_PAGE_CAP_PAGES)
    if skipped:
        output_message += f" Skipped {len(skipped)} entities that are not {_SKIP_LABEL[action]}."
    finish(output_message, result_value, EXECUTION_STATE_COMPLETED)


def run_scoring_action(script_name: str) -> None:
    """Body of ``Get Risk Score``."""
    run_enrichment_action(ACTION_SCORE, script_name)
