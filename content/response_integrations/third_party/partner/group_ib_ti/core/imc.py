"""The Incident Management Center: ``TI IMC Incidents Connector``, ``Get IMC Incident``, ``List IMC
Incident Matches`` and ``Resolve IMC Matches``.

IMC is the incident layer over the TI collections: the tenant's own incident rules match records across collections
and roll them up into incidents. The public v2 API is **read-only** and consumed in four steps - the incident feed on
an opaque ``syncToken`` cursor, one incident by id, the match pointers of one incident per collection (``DESC`` only,
``ASC`` is broken server-side), and the TI record behind a pointer on the collection's **by-id** route. Everything here
goes through ``GroupIBIMCPoller``, which runs the shape guard (``core/errors.validate_response``) on every body - ciaops
reads a renamed ``incidents`` or ``matches`` key as an empty page, which would look like "caught up" or "evidence
unavailable" for ever.

**Retry envelope arithmetic** (why ``compromised/breached`` gets a poller of its own): by default a
request has 120 s per try and the library's retry policy repeats it 6 times on 429/5xx, read and connect errors with
backoff 1+2+4+8+16+32 = 63 s (ciaops 3.4.0 has a per-request budget, ``total_timeout``; this action sets no deadline
on its pollers). One "attempt" on a route that answers 500 after 15-55 s or
drops the connection at 60 s is therefore a 3-8 minute envelope, up to ~15 min on read timeouts (7 tries × 120 s +
63 s) - longer than the action. The breached route is read through a second poller built with
``RetryPolicy.none()`` (one send, at most 120 s), attempted only with at least ``BREACHED_MIN_BUDGET`` (130 s) of the
action's
budget left and at most once per run unless ``breachedDb`` is named alone in ``Collections``. The same class, smaller
and documented: a 5xx on any other route costs ~80 s per lookup, a corrupt ``pageToken`` ~65 s per collection.
Since ciaops 3.4.0 a body that fails part-way (a dropped connection, a cut gzip stream) is read again as well: up to
three more sends with pauses of 2 + 4 + 8 s on every route - a connection the server drops at 60 s costs ~4 min - except
``osi/public_leak``, mounted with one re-read (~2 min; ``transport.ROUTE_BODY_RETRIES``), and the breached
poller, which sends once.

What never reaches a log line or run history: the token (it encodes the last incident's ``updatedAt`` and UUID; ciaops's
own exception text embeds the request URL with it, so no ``str(exc)`` on a drain or lookup path), rule names (customer
free text - ids only), e-mail addresses, rule queries, AI summaries, record bodies, server bodies.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import traceback
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from ciaops import IMCPoller
from ciaops.collections_meta import IMCCollections, IMCSortOrder
from ciaops.exception import InputException, InvalidCursorException, NotFoundException, ParserException
from ciaops.models.imc import IMCIncidentFilter
from ciaops.transport import RetryPolicy
from ciaops.utils import Validator
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyConnectorsDataModel import AlertInfo
from soar_sdk.SiemplifyUtils import unix_now

from .case_feeds import PRIORITY_BY_NAME, _parse_iso_ms, bound_lists, cap_record, cap_strings
from .config import Config
from .connector_common import (  # noqa: F401 - CONTEXT_STORE_READ re-exported
    CONTEXT_STORE_READ,
    TIME_BUDGET_FRACTION,
    _ctx_get,
    _ctx_set,
    _ctx_set_after_cursor,
    int_param,
)
from .enrichment import RESULT_SIZE_SHARE, _int_param
from .errors import (
    CredentialsError,
    DrainInterrupted,
    IntegrationError,
    ParameterError,
    UnexpectedResponseError,
    classify,
    describe_shape,
    validate_response,
)
from .feed import drain
from .links import PLAIN_ID, PORTAL_HOSTS, safe_link
from .masking import MASK_DEFAULT, PARAM_MASK, maybe_mask
from .transport import CappedTransportMixin, ResponseTooLarge
from .utils_manager import GIBConnector

# The monotonic clock and the sleep every pace and budget here is measured against; tests swap them. The sleep looks
# `time.sleep` up at call time (not bound at import), so the test suite's global no-sleep patch reaches it too.
_clock = time.monotonic


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


IMC_COLLECTION = "imc/incidents"
IMC_GRANT = "imc/incidents"  # the grant-list entry (a non-feed entry, like utils/graph)
RESOLUTION_ROUTES = IMCCollections.RESOLUTION_ROUTES
BREACHED_ROUTE = RESOLUTION_ROUTES[IMCCollections.BREACHED_DB]
ALL_COLLECTIONS = IMCCollections.ALL_COLLECTIONS

# -- parameters ----------------------------------------------------------------------------------------------

PARAM_INCIDENT_ID = "Incident ID"
PARAM_COLLECTIONS = "Collections"
PARAM_MAX_MATCHES = "Max matches per collection"
PARAM_MAX_RECORDS = "Max records"
PARAM_MAX_INCIDENTS = "Max incidents per run"
PARAM_WINDOW = "First Run Window Days"
PARAM_STATUSES = "Statuses"
PARAM_MIN_SCORING = "Minimum scoring"
PARAM_RESYNC_EVERY = "Full re-sync every N runs"
PARAM_DEFAULT_SEVERITY = "Default case severity"
MAX_MATCHES_DEFAULT, MAX_MATCHES_CAP = 100, 1000
MAX_RECORDS_DEFAULT, MAX_RECORDS_CAP = 10, 50
MAX_INCIDENTS_MIN = Config.IMC_CONNECTOR_MAX_INCIDENTS_PER_RUN
WINDOW_DEFAULT_DAYS = 1
RESOLVE_RATE_LIMIT_DELAY = 1.5  # 429s at 1.0 s and 1.3 s on compromised/account_group, none at 1.5 s
BREACHED_MIN_BUDGET = 130.0  # seconds left in the action's budget before one 120 s attempt may start
RESYNC_MARGIN = timedelta(minutes=5)
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_RESERVED_SEGMENTS = frozenset({"updated"})
# The nothing-matching probe that proves an IMC route before a 404 is trusted: `updatedAtTo` far in the
# past answers `{incidents: [], nextSyncToken: ""}` on an account that has IMC.
PROBE_UPDATED_AT_TO = "2000-01-01T00:00:00Z"

# -- connector context properties (identifier = the connector instance) ---------------------------------------

CTX_SYNC_TOKEN = "imc_sync_token"
CTX_LAST_UPDATED = "imc_last_updated_at"
CTX_FINGERPRINT = "imc_filter_fingerprint"
CTX_RUNS_SINCE_RESYNC = "imc_runs_since_resync"
CTX_CAUGHT_UP = "imc_caught_up"
# A dropped checkpoint: the SDK has no delete, "" and None are never stored (a filter that matches nothing answers
# ""), so a sentinel marks "start the next run as a first run" after a rejected token whose re-sync failed too.
DROPPED_TOKEN = "<dropped>"

# -- result schemas ---------------------------------------------------------------------------------------------

INCIDENT_KEYS = frozenset({"id", "found", "incident", "ai_summary", "notes"})
LIST_KEYS = frozenset({"id", "found", "collections", "summary", "notes"})
RESOLVE_KEYS = frozenset({"id", "found", "resolved", "summary", "notes"})

# -- fixed texts (never the server's body) -----------------------------------------------------------------------

NOT_FOUND_NOTE = "no such incident (HTTP 404)"
NO_SUMMARY_NOTE = (
    "no AI summary for this incident (older incidents predate the summary; a new incident may receive one later)"
)
OMITTED_NOTE = "incident body omitted: the result would exceed the platform's JSON size limit"
RECORD_OMITTED_NOTE = "record omitted: the result would exceed the platform's JSON size limit"
EVIDENCE_UNAVAILABLE_NOTE = "evidence unavailable: the API no longer serves this collection's matches for this incident"
NO_MATCHES_NOTE = "{}: no matches reported for this incident"
BUDGET_NOTE = "time budget spent"
BREACHED_BUDGET_NOTE = (
    "compromised/breached not attempted: fewer than 130 s of the time budget remain (one attempt can take up to 120 s)"
)
BREACHED_FAILED_NOTE = "compromised/breached did not answer (the route is slow and unreliable; re-run later)"
BREACHED_ONCE_NOTE = (
    "compromised/breached is attempted at most once per run (name breachedDb alone in Collections to "
    "resolve every pointer)"
)
BREACHED_UNSUPPORTED_NOTE = (
    "compromised/breached not attempted: this ciaops version has no retry-free poller (pin ciaops 3.4.0)"
)
BREACHED_FORBIDDEN_NOTE = "compromised/breached answered HTTP 403 for this record; not resolved"
_BREACHED_NOTES = frozenset({
    BREACHED_BUDGET_NOTE,
    BREACHED_FAILED_NOTE,
    BREACHED_FORBIDDEN_NOTE,
    BREACHED_ONCE_NOTE,
    BREACHED_UNSUPPORTED_NOTE,
})
# An incident whose only unresolved evidence is compromised/breached ends COMPLETED: the route fails more often than it
# answers, and a breached failure never fails the action.
BREACHED_ONLY_MESSAGE = (
    "No record resolved for incident {}: the compromised/breached lookups failed or were not attempted ({}); "
    "the route is unreliable live - re-run later."
)
ID_MISMATCH_NOTE = "record id differs from the pointer"
GONE_NOTE = "no longer available in {}"
GRANT_UNVERIFIED_NOTE = (
    "no longer available in {} (the grant check did not answer, so a missing grant is not ruled out - re-run)"
)
NOT_GRANTED_NOTE = "{} is not granted to this account - Ping's result lists the granted entries"
# A by-id 403. One record can be refused while its collection is granted and its other records are read, so a single
# 403 says nothing about the collection: the grant list does, and so do the route's other answers in the run.
RECORD_FORBIDDEN_NOTE = (
    "no longer available in {} (the record answered HTTP 403 while another record of the collection was read)"
)
ROUTE_FORBIDDEN_NOTE = (
    "{} answered HTTP 403 although the account's grant list names the collection, and no other record of it was "
    "read in this run: the record may have been removed, or the collection is refused to this account - re-run, and "
    "check with Group-IB if it repeats"
)
ROUTE_FORBIDDEN_UNVERIFIED_NOTE = (
    "{} answered HTTP 403 and the grant list could not be read, and no other record of the collection was read in "
    "this run: not resolved - re-run"
)
ROUTE_DENIED_NOTE = "not asked: {} answered HTTP 403 for {} records and none was read"
FORBIDDEN_STREAK_LIMIT = 3  # 403s on a route, with no record read, before its remaining pointers are left unasked
FORBIDDEN = "forbidden"  # a row's provisional status, settled once the run knows whether the route served a record
IMC_403_TAIL = " Or IMC is not enabled for this account - Ping's result lists the granted entries."
IMC_NOT_FOUND = (
    "Group-IB API answered HTTP 404 for imc/incidents/updated: IMC is not exposed at this API URL (it must end with "
    "/api/v2/) "
    "or not enabled for this account - Ping's result lists the granted entries."
)
IMC_NOT_GRANTED_WARN = (
    "IMC does not appear among this account's granted entries (user/granted_collections): 0 "
    "incidents may mean IMC is not enabled"
)
BAD_TOKEN_RESYNC = (
    "the stored IMC sync token was rejected (HTTP 400): the checkpoint was dropped and this run re-synchronised from {}"
)
BAD_TOKEN_TWICE = (
    "the stored IMC sync token was rejected (HTTP 400) and the re-synchronisation without a token was rejected too: "
    "the checkpoint "
    "is dropped, the next run starts from the first-run window. If this repeats, check the API URL and the account's "
    "IMC entitlement."
)
# A non-empty page whose nextSyncToken is the token just sent: ciaops ends the walk normally, the same token would be
# saved
# and the same page re-delivered on every run - ingestion would stall on green runs.
TOKEN_ECHOED = (
    "imc/incidents/updated answered incidents with a nextSyncToken equal to the token sent: the cursor did not "
    "advance, so "
    "the stored checkpoint is kept and this run fails instead of re-delivering the same page for ever. If this "
    "repeats, "
    "report it to Group-IB; a connector filter change (or the periodic re-sync) restarts from a time position."
)
FILTERS_CHANGED = (
    "connector filters changed: this run starts as a first run, from the earlier of the last consumed "
    "updatedAt (minus 5 minutes) and the first-run window"
)
WINDOW_NOTE = "window missing or unparseable: createdAt/updatedAt used"
PRIORITY_NOTE = "out of range or not an integer"

# The rule's priority (1 = highest, per the portal's convention) -> SOAR case priority. Named, tested, documented.
PRIORITY_TABLE: dict[int, int] = {
    1: PRIORITY_BY_NAME["Critical"],
    2: PRIORITY_BY_NAME["Critical"],
    3: PRIORITY_BY_NAME["High"],
    4: PRIORITY_BY_NAME["High"],
    5: PRIORITY_BY_NAME["Medium"],
    6: PRIORITY_BY_NAME["Medium"],
    7: PRIORITY_BY_NAME["Low"],
    8: PRIORITY_BY_NAME["Low"],
    9: PRIORITY_BY_NAME["Informative"],
    10: PRIORITY_BY_NAME["Informative"],
}

# The retry-free poller is built with the library's public retry policy (ciaops 3.4.0); before that it hung on
# a private mount method and this flag guarded the library version.
BREACHED_RETRIES_SUPPORTED = True


# -- what ciaops itself logs on the IMC paths -----------------------------------------------------------

# `syncToken=<v>` in a URL, `syncToken: <v>`, and the dict form ciaops's DEBUG line prints (`'syncToken': '<v>...'`).
_TOKEN_IN_TEXT = re.compile(r"((?:syncToken|pageToken|sync_token|page_token)['\"]?\s*[=:]\s*['\"]?)[^&\s,;)\"'}]+")
CURSOR_REJECTED_LOG = (
    "IMC rejected the stored cursor (HTTP 400): the checkpoint is unusable; a new sync starts without one."
)


class _RedactImcLog(logging.Filter):
    """ciaops logs the request URL on a 429/5xx/connection failure (the incident feed's URL carries `syncToken`, a
    match page's `pageToken`) and quotes the server's detail when it rejects a cursor. Neither may reach a log line:
    the token encodes the last incident's position, the detail is server text. Logger filters are not inherited, so
    the filter is attached to each ciaops logger an IMC path writes to."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        if message.startswith("IMC rejected the"):
            message = CURSOR_REJECTED_LOG
        message = _TOKEN_IN_TEXT.sub(r"\1<redacted>", message)
        record.msg, record.args = message, None
        return True


_IMC_LOG_FILTER = _RedactImcLog()
# urllib3 logs the request path with its query on a retry ("Retrying (...) after connection broken by ...: <url>") on
# its own logger; the filter only rewrites token values, so it is safe process-wide.
for _name in (
    "ciaops.pollers.base",
    "ciaops.pollers.imc",
    "ciaops.generators.base",
    "ciaops.generators.imc",
    "urllib3.connectionpool",
    "urllib3.util.retry",
):
    _logger = logging.getLogger(_name)
    if not any(isinstance(f, _RedactImcLog) for f in _logger.filters):
        _logger.addFilter(_IMC_LOG_FILTER)


# -- poller ------------------------------------------------------------------------------------------------------


class GroupIBIMCPoller(CappedTransportMixin, IMCPoller):
    """``IMCPoller`` that runs the shape guard on every decoded body and records its retry setting. Its transport
    carries the ``osi/public_leak`` byte cap, so a resolved public-leak pointer cannot outgrow the action."""

    retries: int | None = (
        None  # None = ciaops's default retry policy (6 retries); 0 = the breached-route poller (one send)
    )

    def send_request(self, endpoint: str, *args: Any, **kwargs: Any) -> Any:
        body = super().send_request(endpoint, *args, **kwargs)
        if kwargs.get("decode", True) and isinstance(endpoint, str):
            validate_response(endpoint, body)
        return body


def build_imc_poller(
    username: str,
    api_key: str,
    api_url: str,
    verify_ssl: bool = True,
    *,
    retries: int | None = None,
    limiter: Limiter | None = None,
) -> GroupIBIMCPoller:
    """The IMC poller with the integration's User-Agent and `Verify SSL` (as ``PlaybookAdapter`` does for the TI
    poller);
    ``retries=0`` builds it with ``RetryPolicy.none()``: every request is sent strictly once - no retry on a status or a
    failed read, and no second read of a body that failed (the compromised/breached rule).

    ``limiter`` is handed to the library as its ``rate_limiter``: ciaops 3.4.0 waits on it before the incident
    read, every page of a walk started without a pace of its own, every match lookup and every repeat of those requests.
    Without one the poller keeps the library's own limiter (one request start a second). A plain ``send_request`` - the
    grant probe - is not paced by the library on an IMC poller: its caller waits."""
    if retries not in (None, 0):
        raise ValueError("retries is None (the library's default policy) or 0 (one send)")
    policy = RetryPolicy.none() if retries == 0 else None
    pace = {} if limiter is None else {"rate_limiter": limiter}
    poller = GroupIBIMCPoller(username=username, api_key=api_key, api_url=api_url, retry=policy, **pace)
    poller.set_verify(bool(verify_ssl))
    poller.set_product(
        product_type=Config.PRODUCT_TYPE,
        product_name=Config.PRODUCT_NAME,
        product_version=Config.PRODUCT_VERSION,
        integration_name=Config.INTEGRATION,
        integration_version=Config.INTEGRATION_VERSION,
    )
    poller.limit_body_rereads()  # one re-read on osi/public_leak; the one-send poller keeps none
    poller.retries = retries
    return poller


class Limiter:
    """One request start every ``delay`` seconds, start-to-start; the first call never waits (one limiter
    for every request of an action, including the incident read and the match pages)."""

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self._last: float | None = None

    def wait(self) -> None:
        now = _clock()
        if self._last is not None and now < self._last + self.delay:
            _sleep(self._last + self.delay - now)
        self._last = _clock()


# -- parameters ----------------------------------------------------------------------------------------------------


def incident_id_param(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        raise ValueError(f"{PARAM_INCIDENT_ID} is required.")
    if text.lower() in _RESERVED_SEGMENTS:
        raise ValueError(f"{PARAM_INCIDENT_ID} must be an incident id, not a reserved path segment ({text.lower()}).")
    if not _UUID.match(text):
        raise ValueError(f"{PARAM_INCIDENT_ID} must be a UUID (8-4-4-4-12 hexadecimal digits), got {text!r}.")
    return text


def collections_param(raw: Any) -> list[str] | None:
    """The ``Collections`` parameter: empty = every collection with a non-zero count; else canonical collection keys
    (any of the three spellings ciaops accepts). An unknown or reserved name is a bad parameter."""
    wanted = [part.strip() for part in str(raw or "").split(",") if part.strip()]
    if not wanted:
        return None
    keys: list[str] = []
    for name in wanted:
        try:
            key = IMCCollections.normalize_collection(name)
        except InputException as exc:
            raise ValueError(
                f"{PARAM_COLLECTIONS} names {name!r}, which is not an IMC collection key ({exc}). Known: "
                f"{', '.join(ALL_COLLECTIONS)}."
            ) from None
        if key not in keys:
            keys.append(key)
    return keys


def filter_fingerprint(params: dict[str, Any]) -> str:
    """sha256 of the normalised filter parameters: the cursor is not bound to the filter, so a changed filter
    means a first run."""
    normalised = {
        "statuses": sorted(params.get("statuses") or []),
        "collections": sorted(params.get("collections") or []),
        "scoring_from": params.get("scoring_from"),
    }
    return hashlib.sha256(json.dumps(normalised, sort_keys=True).encode("utf-8")).hexdigest()


def resync_position(last_updated_at: Any, window_days: int, now: datetime) -> datetime:
    """Where a re-sync starts: ``min(stored position - margin, now - window)`` - never forward of the
    stored position, so a paused connector or a bulk re-stamp catch-up never skips incidents."""
    window_start = now - timedelta(days=window_days)
    stored = _parse_iso(last_updated_at)
    if stored is None:
        return window_start
    return min(stored - RESYNC_MARGIN, window_start)


def _parse_iso(value: Any) -> datetime | None:
    ms = _parse_iso_ms(value) if isinstance(value, str) else None
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc) if ms is not None else None


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# -- incident -> alert -----------------------------------------------------------------------------------------------


def case_priority(priority: Any, default: int) -> tuple[int, str | None]:
    """The case priority for a rule priority, or the default with a note when the value is out of range or not an
    int."""
    if isinstance(priority, bool) or not isinstance(priority, int) or priority not in PRIORITY_TABLE:
        return default, PRIORITY_NOTE
    return PRIORITY_TABLE[priority], None


def window_times(incident: dict[str, Any], default: int) -> tuple[int, int, str | None]:
    """``(start_ms, end_ms, note)`` from ``windowStart`` / ``windowEnd``; ``createdAt`` / ``updatedAt`` when either is
    missing or unparseable, ``default`` when those are too."""
    start, end = _parse_iso_ms(incident.get("windowStart")), _parse_iso_ms(incident.get("windowEnd"))
    if start is not None and end is not None:
        return start, end, None
    created, updated = _parse_iso_ms(incident.get("createdAt")), _parse_iso_ms(incident.get("updatedAt"))
    if created is not None or updated is not None:
        return created if created is not None else updated, updated if updated is not None else created, WINDOW_NOTE
    return default, default, WINDOW_NOTE


def dedupe_incidents(incidents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One copy per id, the **newest** ``updatedAt`` winning (an incident updated mid-walk appears twice in one run;
    the TI connector keeps the first, here the last copy is the current one)."""
    kept: dict[str, dict[str, Any]] = {}
    for incident in incidents:
        iid = incident.get("id")
        if not isinstance(iid, str) or not iid:
            kept[f"<no-id-{id(incident)}>"] = incident
            continue
        previous = kept.get(iid)
        if previous is None or _newer_or_equal(incident.get("updatedAt"), previous.get("updatedAt")):
            kept[iid] = incident
    return list(kept.values())


def _newer_or_equal(candidate: Any, current: Any) -> bool:
    a, b = _parse_iso_ms(candidate), _parse_iso_ms(current)
    if a is None or b is None:
        return True  # order of arrival wins when the stamps cannot be compared
    return a >= b


def _rule(incident: dict[str, Any]) -> dict[str, Any]:
    revision = incident.get("incidentRuleRevision")
    rule = revision.get("incidentRule") if isinstance(revision, dict) else None
    return rule if isinstance(rule, dict) else {}


def _revision(incident: dict[str, Any]) -> dict[str, Any]:
    revision = incident.get("incidentRuleRevision")
    return revision if isinstance(revision, dict) else {}


def _counts(incident: dict[str, Any]) -> tuple[int, dict[str, int]]:
    block = incident.get("matchCounts")
    block = block if isinstance(block, dict) else {}
    by = block.get("byCollection")
    by = by if isinstance(by, dict) else {}
    return _as_int(block.get("total")), {key: _as_int(by.get(key)) for key in ALL_COLLECTIONS}


def _as_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return 0


def _user_id(block: Any) -> str | None:
    if not isinstance(block, dict):
        return None
    value = block.get("id")
    return str(value) if value not in (None, "", 0, "0") else None


def portal_link(incident_id: str | None) -> str | None:
    return IMCCollections.incident_portal_link(incident_id) if isinstance(incident_id, str) and incident_id else None


def build_event(
    incident: dict[str, Any], event_time: tuple[int, int], priority_note: str | None, window_note: str | None
) -> dict[str, Any]:
    """The flattened event of an incident (masked only when the switch is on): an allow-list of fields (no author /
    assignee e-mail, no AI
    description), the keys the ontology maps (``a_b``)."""
    total, by = _counts(incident)
    rule, revision = _rule(incident), _revision(incident)
    rules = revision.get("collectionRules") if isinstance(revision.get("collectionRules"), dict) else {}
    summary = incident.get("aiSummary") if isinstance(incident.get("aiSummary"), dict) else None
    tags = rule.get("tags")
    event: dict[str, Any] = {
        "id": incident.get("id"),
        "number": incident.get("number"),
        "status": incident.get("status"),
        "windowStart": incident.get("windowStart"),
        "windowEnd": incident.get("windowEnd"),
        "createdAt": incident.get("createdAt"),
        "updatedAt": incident.get("updatedAt"),
        "matchCounts_total": total,
        **{f"matchCounts_byCollection_{key}": by[key] for key in ALL_COLLECTIONS},
        "incidentRule_id": rule.get("id"),
        "incidentRule_name": rule.get("name"),
        "incidentRule_priority": rule.get("priority"),
        "incidentRule_scoring": rule.get("scoring"),
        "incidentRule_tags": ", ".join(str(t) for t in tags) if isinstance(tags, list) else None,
        "incidentRuleRevision_id": revision.get("id"),
        "incidentRuleRevision_versionNumber": revision.get("versionNumber"),
        "incidentRuleRevision_isCurrent": revision.get("isCurrent"),
        **{
            f"collectionRules_{key}_query": (rules.get(key) or {}).get("query")
            if isinstance(rules.get(key), dict)
            else None
            for key in ALL_COLLECTIONS
        },
        "aiSummary_level": summary.get("level") if summary else None,
        "aiSummary_title": summary.get("title") if summary else None,
        "has_ai_summary": summary is not None,
        "assignee_id": _user_id(incident.get("assignee")),
        "portal_link": portal_link(incident.get("id")),
        "priority_note": priority_note,
        "window_note": window_note,
        "StartTime": event_time[0],
        "EndTime": event_time[1],
        "event_type": IMC_COLLECTION,
        "device_product": Config.GC_ALERT_PRODUCT,
        "collection": IMC_COLLECTION,
        "record_id": incident.get("id"),
    }
    return event


def build_alert(siemplify: Any, incident: dict[str, Any], default_priority: int) -> Any:
    """One ``AlertInfo`` for an incident (masked only when the switch is on): grouped on the incident id, a new display
    id per delivery."""
    iid = incident["id"]
    rule = _rule(incident)
    rule_name = rule.get("name") if isinstance(rule.get("name"), str) else "(unnamed rule)"
    start, end, window_note = window_times(incident, unix_now())
    priority, priority_note = case_priority(rule.get("priority"), default_priority)
    number = incident.get("number")

    alert = AlertInfo()
    alert.display_id = "imc:{}:{}".format(iid, incident.get("updatedAt") or unix_now())
    alert.ticket_id = iid
    alert.source_grouping_identifier = iid
    alert.name = "IMC incident #{}: {}".format(number if number is not None else "?", rule_name)
    alert.rule_generator = "{} {}: {}".format(Config.GC_RULE_GENERATOR_PREFIX, IMC_COLLECTION, rule_name)
    alert.start_time = start
    alert.end_time = end
    alert.priority = priority
    alert.device_vendor = Config.GC_ALERT_VENDOR
    alert.device_product = Config.GC_ALERT_PRODUCT
    alert.environment = siemplify.context.connector_info.environment
    link = safe_link(portal_link(iid), PORTAL_HOSTS)
    alert.source_system_url = link
    # Which Group-IB item this is, and where to open it: the number, the id and a checked link - never the rule's text.
    alert.description = "Group-IB IMC incident{}{}{}".format(
        " #{}".format(number) if isinstance(number, int) and not isinstance(number, bool) else "",
        " ({})".format(iid) if PLAIN_ID.match(iid) else "",
        " - {}".format(link) if link else "",
    )
    alert.events = [build_event(incident, (start, end), priority_note, window_note)]
    return alert


def build_alerts(siemplify: Any, incidents: list[dict[str, Any]], default_priority: int) -> list[Any]:
    alerts: list[Any] = []
    for incident in incidents:
        iid = incident.get("id")
        if not isinstance(iid, str) or not iid:
            siemplify.LOGGER.warn("Skipping an IMC incident without an id")
            continue
        try:
            alerts.append(build_alert(siemplify, incident, default_priority))
        except Exception:  # noqa: BLE001 - one bad incident must not lose the run; the id only (no exception text: it may carry fields)
            siemplify.LOGGER.error("Failed to build an alert for IMC incident {}".format(iid))
    return alerts


# -- connector -----------------------------------------------------------------------------------------------------


def _stored_token(value: Any) -> str | None:
    return value if isinstance(value, str) and value and value != DROPPED_TOKEN else None


def _connector_filter(
    statuses: list[str], collections: list[str], min_scoring: int | None, updated_at_from: datetime | None
) -> IMCIncidentFilter:
    return IMCIncidentFilter(
        statuses=statuses or None,
        collections=collections or None,
        scoring_from=min_scoring,
        updated_at_from=updated_at_from,
    )


def _validate_filter_parameter(name: str, **field: Any) -> None:
    """Build a filter with one field so a bad value is named by its parameter (ciaops raises InputException)."""
    try:
        IMCIncidentFilter(**field)
    except InputException as exc:
        raise ParameterError(f"{name}: {exc}") from None


def _with_imc_tail(error: IntegrationError) -> IntegrationError:
    """A 403 on an IMC route may be the key or IMC not enabled: both causes are named."""
    if isinstance(error, CredentialsError) and error.status == 403 and IMC_403_TAIL not in str(error):
        return CredentialsError(str(error) + IMC_403_TAIL, status=403, cause=error.cause)
    return error


def _walk_incidents(
    poller: Any,
    request_filter: IMCIncidentFilter,
    sync_token: str | None,
    max_incidents: int,
    deadline: float | None,
    *,
    mask: bool,
) -> tuple[list[Any], str | None]:
    """One drain of the incident feed: pages masked when the switch is on, the token of the last consumed page. A 404 on
    the feed is the IMC
    route missing; ``DrainInterrupted`` propagates for the caller to decide."""
    walk = poller.create_incidents_walk(
        request_filter, sync_token=sync_token
    )  # paced by the poller's limiter (the library's, 1 s)
    try:
        return drain(
            walk,
            lambda portion: [maybe_mask(i, IMC_COLLECTION, mask) for i in portion.incidents],
            max_records=max_incidents,
            deadline=deadline,
            cursor_of=lambda portion: portion.next_sync_token,
        )
    except NotFoundException:
        raise IntegrationError(IMC_NOT_FOUND, status=404) from None
    except ParserException as exc:
        raise UnexpectedResponseError(
            "imc/incidents/updated answered a body ciaops could not parse as an object"
        ) from exc


def run_incidents_connector(siemplify: Any) -> tuple[list[Any], Callable[[], None]]:
    """Body of ``TI IMC Incidents Connector`` (run through ``core.connector_common.run_connector``): parameters, the
    stored checkpoint (token, position, filter fingerprint, re-sync counter), one bounded drain of
    ``imc/incidents/updated`` masked page by page, alerts upserted on the incident id. Returns the alerts and the
    call that saves the checkpoint - once, after the drain, and never in a Test run."""
    started = _clock()

    max_incidents = int_param(siemplify, PARAM_MAX_INCIDENTS, MAX_INCIDENTS_MIN)
    window_days = int_param(siemplify, PARAM_WINDOW, WINDOW_DEFAULT_DAYS)
    resync_every = int_param(siemplify, PARAM_RESYNC_EVERY, 0)
    statuses_raw = siemplify.extract_connector_param(param_name=PARAM_STATUSES, print_value=True) or ""
    scoring_raw = siemplify.extract_connector_param(param_name=PARAM_MIN_SCORING, print_value=True)
    collections_raw = siemplify.extract_connector_param(param_name=PARAM_COLLECTIONS, print_value=True) or ""
    default_severity = siemplify.extract_connector_param(
        param_name=PARAM_DEFAULT_SEVERITY, default_value="Medium", print_value=True
    )
    python_timeout = int_param(siemplify, "PythonProcessTimeout", 630, print_value=False)
    mask = siemplify.extract_connector_param(
        param_name=PARAM_MASK, default_value=MASK_DEFAULT, input_type=bool, print_value=False
    )
    siemplify.LOGGER.info("{}: {}".format(PARAM_MASK, "on" if mask else "off"))

    if max_incidents < MAX_INCIDENTS_MIN:
        raise ParameterError(
            "{} must be at least {} (the server's page size is fixed at 100 and a run stops on a page boundary, so a "
            "smaller value "
            "cannot be honoured), got {}".format(PARAM_MAX_INCIDENTS, MAX_INCIDENTS_MIN, max_incidents)
        )
    if window_days < 1:
        raise ParameterError("{} must be at least 1, got {}".format(PARAM_WINDOW, window_days))
    if resync_every < 0:
        raise ParameterError(
            "{} must be 0 (off) or a positive number of runs, got {}".format(PARAM_RESYNC_EVERY, resync_every)
        )
    if default_severity not in PRIORITY_BY_NAME:
        raise ParameterError(
            "{} {!r} is not one of {}".format(PARAM_DEFAULT_SEVERITY, default_severity, ", ".join(PRIORITY_BY_NAME))
        )
    statuses = [part.strip() for part in str(statuses_raw).split(",") if part.strip()]
    if statuses:
        _validate_filter_parameter(PARAM_STATUSES, statuses=statuses)
    min_scoring: int | None = None
    if str(scoring_raw or "").strip():
        try:
            min_scoring = int(str(scoring_raw).strip())
        except ValueError:
            raise ParameterError(
                "{} must be a whole number between 0 and 100, got {!r}".format(PARAM_MIN_SCORING, scoring_raw)
            ) from None
        if not 0 <= min_scoring <= 100:
            raise ParameterError("{} must be between 0 and 100, got {}".format(PARAM_MIN_SCORING, min_scoring))
    try:
        collections = collections_param(collections_raw) or []
    except ValueError as exc:  # the parameter's own text: which names it takes
        raise ParameterError(str(exc)) from None
    if collections:
        _validate_filter_parameter(PARAM_COLLECTIONS, collections=collections)
    default_priority = PRIORITY_BY_NAME[default_severity]
    deadline = started + TIME_BUDGET_FRACTION * python_timeout
    fingerprint = filter_fingerprint({"statuses": statuses, "collections": collections, "scoring_from": min_scoring})

    creds = (
        siemplify.extract_connector_param(param_name="API login", print_value=False),
        siemplify.extract_connector_param(param_name="API key", print_value=False),
        siemplify.extract_connector_param(param_name="API URL", print_value=False),
    )
    verify_ssl = siemplify.extract_connector_param(
        param_name="Verify SSL", default_value=True, input_type=bool, print_value=True
    )
    username, api_key, api_url, verify_ssl = GIBConnector(siemplify).credentials(creds, verify_ssl)
    poller = build_imc_poller(username, api_key, api_url, verify_ssl)

    identifier = siemplify.context.connector_info.identifier
    token = _stored_token(_ctx_get(siemplify, identifier, CTX_SYNC_TOKEN))
    last_updated = _ctx_get(siemplify, identifier, CTX_LAST_UPDATED)
    stored_fingerprint = _ctx_get(siemplify, identifier, CTX_FINGERPRINT)
    runs_since = _as_int(_ctx_get(siemplify, identifier, CTX_RUNS_SINCE_RESYNC))
    was_caught_up = str(_ctx_get(siemplify, identifier, CTX_CAUGHT_UP)) == "1"

    filters_changed = stored_fingerprint is not None and stored_fingerprint != fingerprint
    if filters_changed:
        siemplify.LOGGER.info(FILTERS_CHANGED)
    first_run = token is None or filters_changed
    periodic = resync_every > 0 and not first_run and runs_since >= resync_every and was_caught_up
    now = datetime.now(timezone.utc)

    if first_run or periodic:
        start = resync_position(last_updated, window_days, now)
        siemplify.LOGGER.info(
            "{}: polling imc/incidents/updated from {} (window {} day(s))".format(
                "First run" if first_run else "Periodic re-sync", _iso(start), window_days
            )
        )
        request_filter, sync_token = _connector_filter(statuses, collections, min_scoring, start), None
    else:
        siemplify.LOGGER.info(
            "Polling imc/incidents/updated from the stored sync token (token length {})".format(len(token))
        )
        request_filter, sync_token = _connector_filter(statuses, collections, min_scoring, None), token

    interrupted = False
    try:
        records, last_cursor = _walk_incidents(poller, request_filter, sync_token, max_incidents, deadline, mask=mask)
    except DrainInterrupted as stopped:
        cause = stopped.error.cause
        if isinstance(cause, InvalidCursorException) and stopped.portions == 0 and sync_token is not None:
            # The stored token is malformed (never one of ours: a 400 only for malformed input). Drop
            # the checkpoint, re-sync once in this run from a position never forward of the stored one.
            start = resync_position(last_updated, window_days, now)
            siemplify.LOGGER.warn("InvalidCursorException: " + BAD_TOKEN_RESYNC.format(_iso(start)))
            if not siemplify.is_test_run:  # a Test run stores nothing
                _ctx_set(siemplify, identifier, CTX_SYNC_TOKEN, DROPPED_TOKEN)
            try:
                records, last_cursor = _walk_incidents(
                    poller,
                    _connector_filter(statuses, collections, min_scoring, start),
                    None,
                    max_incidents,
                    deadline,
                    mask=mask,
                )
            except DrainInterrupted as again:
                if isinstance(again.error.cause, InvalidCursorException):
                    raise IntegrationError(BAD_TOKEN_TWICE, status=400) from None
                records, last_cursor, interrupted = _keep_consumed(siemplify, again)
            first_run = True
        else:
            records, last_cursor, interrupted = _keep_consumed(siemplify, stopped)
    except CredentialsError as error:
        raise _with_imc_tail(error) from None

    if sync_token is not None and records and last_cursor == sync_token:
        raise UnexpectedResponseError(TOKEN_ECHOED)  # nothing written: the checkpoint stays where it was

    budget_spent = _clock() >= deadline
    caught_up = len(records) < max_incidents and not budget_spent and not interrupted
    incidents = dedupe_incidents(records)
    siemplify.LOGGER.info(
        "Fetched {} incident(s) ({} distinct) from imc/incidents/updated; caught up: {}".format(
            len(records), len(incidents), caught_up
        )
    )

    if first_run and not records:
        try:
            granted = poller.send_request(endpoint="user/granted_collections")
        except Exception:  # noqa: BLE001 - the WARN is advisory; the run's own outcome is above
            granted = None
        if isinstance(granted, list) and not any(
            isinstance(g, dict) and g.get("collection") == IMC_GRANT for g in granted
        ):
            siemplify.LOGGER.warn(IMC_NOT_GRANTED_WARN)

    alerts = build_alerts(siemplify, incidents, default_priority)

    def commit() -> None:
        # Write order: counter, caught-up, last updatedAt, the token, and the filter fingerprint LAST. If an earlier
        # write fails, the token has not moved and the next run re-reads the same incidents (an upsert) instead of
        # skipping them. The fingerprint comes after the token: written first, a failure further on left the new
        # filters' fingerprint beside the old filters' token, and the next run resumed that token under the new
        # filters, skipping the window the change was meant to re-read. The fingerprint write follows the saved token,
        # so its failure must not abort the run either: before `return_package` that dropped this run's alerts for
        # good on a resume run, whose next run resumes the new token. It is logged with a fixed text and the alerts
        # are delivered; on a filter-change run the stale fingerprint makes the next run a first run again (a re-read,
        # alerts upsert on the id). Always written, also on a nothing-matched first run.
        _ctx_set(siemplify, identifier, CTX_RUNS_SINCE_RESYNC, 1 if (first_run or periodic) else runs_since + 1)
        _ctx_set(siemplify, identifier, CTX_CAUGHT_UP, "1" if caught_up else "0")
        if last_cursor:
            newest = max(
                (i.get("updatedAt") for i in incidents if _parse_iso_ms(i.get("updatedAt")) is not None),
                key=_parse_iso_ms,
                default=None,
            )
            if newest:
                _ctx_set(siemplify, identifier, CTX_LAST_UPDATED, newest)
            _ctx_set(siemplify, identifier, CTX_SYNC_TOKEN, last_cursor)
            siemplify.LOGGER.info("Saved sync token (token length {})".format(len(last_cursor)))
        _ctx_set_after_cursor(siemplify, identifier, CTX_FINGERPRINT, fingerprint)

    siemplify.LOGGER.info(
        "Returning {} alert(s) ({} incident(s), {} duplicate(s) by id dropped)".format(
            len(alerts), len(records), len(records) - len(incidents)
        )
    )
    return alerts, commit


def _keep_consumed(siemplify: Any, stopped: DrainInterrupted) -> tuple[list[Any], str | None, bool]:
    """The mid-run failure rule: a credentials failure or nothing consumed fails the run; otherwise the pages
    that
    arrived are kept and their token saved. Logged by class and status only - ciaops's text carries the request URL
    with the token."""
    error = stopped.error
    if not stopped.records and not isinstance(error, CredentialsError) and _closed(error, error.cause or error):
        raise IntegrationError(_sentence(_closed_text(error)), cause=error.cause, transport=error.transport) from None
    if isinstance(error, CredentialsError) or not stopped.records:
        # `from None`: the platform logs the unhandled exception with its chain, and ciaops's text in the chain carries
        # the request URL with `syncToken=`; the cause stays on `.cause`.
        raise _with_imc_tail(error) from None
    # A cursor rejected on a later page is named for what it is (a server fault: our own token cannot be malformed).
    name = type(error.cause).__name__ if isinstance(error.cause, InvalidCursorException) else type(error).__name__
    siemplify.LOGGER.error(
        "{} after {} page(s) / {} incident(s) (status {}, transport {}): the pages that arrived are kept, their token "
        "saved; the next run continues".format(
            name, stopped.portions, len(stopped.records), error.status, error.transport
        )
    )
    return stopped.records, stopped.last_cursor, True


# -- actions: shared ------------------------------------------------------------------------------------------------


def action_budget(siemplify: Any) -> float | None:
    """A ``_clock()`` value after which no further request is started: 60 % of what the platform deadline leaves."""
    deadline_ms = getattr(siemplify, "execution_deadline_unix_time_ms", 0) or 0
    if not isinstance(deadline_ms, (int, float)) or deadline_ms <= 0:
        return None
    remaining = max(0.0, deadline_ms / 1000 - time.time())
    return _clock() + remaining * TIME_BUDGET_FRACTION


def _budget_left(deadline: float | None) -> float | None:
    return None if deadline is None else deadline - _clock()


def _probe_imc(poller: Any, state: dict[str, bool]) -> None:
    """A 404 on an IMC route is "no such incident" only once one nothing-matching ``imc/incidents/updated`` request
    answered 200; its own 404 or 403 names IMC."""
    if state.get("proven"):
        return
    try:
        poller.search_updated_incidents(IMCIncidentFilter(updated_at_to=PROBE_UPDATED_AT_TO))
    except NotFoundException:
        raise IntegrationError(IMC_NOT_FOUND, status=404) from None
    except Exception as exc:  # noqa: BLE001 - classified; unknown errors propagate
        failure = classify(exc)
        if failure is None:
            raise
        raise _with_imc_tail(failure) from exc
    state["proven"] = True


def fetch_incident(poller: Any, incident_id: str, state: dict[str, bool]) -> dict[str, Any] | None:
    """The incident object (the body **is** the incident), or ``None`` for a trusted 404."""
    try:
        parser = poller.fetch_incident(incident_id)
    except NotFoundException:
        _probe_imc(poller, state)
        return None
    except InputException as exc:  # the id is validated before this call; belt and braces
        raise ValueError(f"{PARAM_INCIDENT_ID}: {exc}") from None
    except ParserException as exc:
        raise UnexpectedResponseError(
            f"imc/incidents/{incident_id} answered a body that is not the incident object"
        ) from exc
    state["proven"] = True
    record = parser.raw_dict
    return record if isinstance(record, dict) else {}


# A server that closes the connection mid-request reads as "network or DNS problem" (`connect`) or as a certificate
# problem (`tls`, an SSL EOF) in the shared classification - both send the operator the wrong way (the
# markers are those of `core/report.py`).
_CLOSED_MARKERS = (
    "EOF",
    "Connection broken",
    "connection has been closed",
    "ConnectionResetError",
    "RemoteDisconnected",
    "Connection aborted",
)
CONNECTION_CLOSED = (
    "the connection to the Group-IB API closed during the request (connection closed by the server): re-run"
)
# A TLS EOF (`tls` transport) is also how a handshake cut short by a TLS-inspecting proxy reads: worded as
# core/errors.classify words it, never "by the server", never "after the SDK's retries" - urllib3's Retry does
# not cover a close while the body is read.
TLS_CLOSED = (
    "the Group-IB API, or a proxy on the way, closed the TLS connection (EOF) during the request; if every run fails "
    "this way, check for a TLS-inspecting proxy - re-run"
)


def _closed(failure: IntegrationError, exc: Exception) -> bool:
    return failure.transport in ("connect", "tls") and any(marker in str(exc) for marker in _CLOSED_MARKERS)


def _closed_text(failure: IntegrationError) -> str:
    """The lower-case sentence for a closed connection: the TLS wording on ``tls``, the server close otherwise."""
    return TLS_CLOSED if failure.transport == "tls" else CONNECTION_CLOSED


def _sentence(text: str) -> str:
    return text[0].upper() + text[1:] + "."


def _failure_message(exc: Exception) -> str | None:
    failure = classify(exc)
    if failure is None:
        return None
    if _closed(failure, exc):
        return _sentence(_closed_text(failure))
    return _with_imc_tail(failure).action_message


def _sdk_size(part: Any) -> int:
    return len(json.dumps(json.dumps(part)))


def _ai_summary(masked: dict[str, Any]) -> dict[str, Any]:
    summary = masked.get("aiSummary")
    if not isinstance(summary, dict) or not summary:
        return {"available": False, "level": None, "title": None, "description": None}
    return {
        "available": True,
        "level": summary.get("level"),
        "title": summary.get("title"),
        "description": summary.get("description"),
    }


def _check_counts(incident: dict[str, Any]) -> None:
    """The counts are the baseline of both match actions: a renamed `matchCounts` / `byCollection` must not read as
    "no matches" on a green run. Checked here, not in the by-id shape rule, so that
    `Get IMC Incident` still shows an incident whose counts moved; key names and types only."""
    path = "imc/incidents/{}".format(incident.get("id"))
    block = incident.get("matchCounts")
    if not isinstance(block, dict):
        raise UnexpectedResponseError(
            "{} answered an incident {} whose 'matchCounts' is {} instead of an object".format(
                path, describe_shape(incident), type(block).__name__ if "matchCounts" in incident else "missing"
            )
        )
    # Both keys are required whatever the total: `{}` or a renamed `total` / `byCollection` is not "no matches".
    # A present, all-zero block is an answer.
    raw_total, by = block.get("total"), block.get("byCollection")
    if isinstance(raw_total, bool) or not isinstance(raw_total, int):
        raise UnexpectedResponseError(
            "{} answered 'matchCounts' {} whose 'total' is {} instead of an integer".format(
                path, describe_shape(block), type(raw_total).__name__ if "total" in block else "missing"
            )
        )
    if not isinstance(by, dict):
        raise UnexpectedResponseError(
            "{} answered 'matchCounts' {} whose 'byCollection' is {} instead of an object".format(
                path, describe_shape(block), type(by).__name__ if "byCollection" in block else "missing"
            )
        )
    # Counted over the 11 camelCase keys only - the ones `_counts` / `targets_of` read. A count under another spelling
    # (`COLLECTION_*`, a path segment) is as invisible to the walk as a missing one.
    if raw_total > 0 and not any(_as_int(by.get(key)) > 0 for key in ALL_COLLECTIONS):
        raise UnexpectedResponseError(
            "{} answered 'matchCounts' with a total but no non-zero count under the documented 'byCollection' keys "
            "({})".format(path, describe_shape(by))
        )


def targets_of(incident: dict[str, Any], wanted: list[str] | None) -> tuple[list[tuple[str, int]], list[str]]:
    """``([(collection, count)], zero_count_named)``: the collections to walk - the named ones, or every one with a
    non-zero count - by count descending (ties in the API's declared order), plus the named keys with a zero count.
    Raises ``UnexpectedResponseError`` when the counts are not where they belong (``_check_counts``)."""
    _check_counts(incident)
    _, counts = _counts(incident)
    keys = wanted if wanted is not None else [key for key in ALL_COLLECTIONS if counts.get(key, 0) > 0]
    zero = [key for key in keys if counts.get(key, 0) <= 0]
    fired = [(key, counts[key]) for key in keys if counts.get(key, 0) > 0]
    order = {key: index for index, key in enumerate(ALL_COLLECTIONS)}
    fired.sort(key=lambda item: (-item[1], order.get(item[0], 99)))
    return fired, zero


def _walk_matches(poller: Any, incident_id: str, collection: str, limit: int) -> Iterator[Any]:
    """Yield the ``matchInfo`` objects of ``collection`` (DESC, deduped) until ``limit`` of them were seen; returns the
    number yielded through the generator's return value is not needed - the caller counts. Raises what the walk raises.

    Paced by the poller's limiter: the walk is started without a pace of its own, so the library waits on the
    one limiter of the poller before every page request - and only then: the walk stops on an empty page or a page
    without ``nextPageToken``, so no wait is spent on a request that never comes."""
    walk = poller.create_matches_walk(incident_id, collection, sort_order=IMCSortOrder.DESC)
    pages = iter(walk)
    seen = 0
    while True:
        try:
            page = next(pages)
        except StopIteration:
            return
        infos = list(page.match_infos)
        for info in infos:
            yield info
            seen += 1
            if seen >= limit:
                return
        if not infos or not getattr(page, "next_page_token", None):
            return


def _match_row(info: dict[str, Any]) -> dict[str, Any]:
    # No `idInIncident` and no `nextPageToken`: base64url keysets a playbook would be tempted to persist.
    return {
        "collection_item_id": info.get("collectionItemId"),
        "status": info.get("status"),
        "matched_at": info.get("matchedAt"),
    }


def _per_collection_failure(exc: Exception) -> tuple[str | None, IntegrationError | None]:
    """``(note, None)`` when the failure is that collection's alone (5xx after the retries, a dropped connection);
    ``(None, error)`` when it is run-level (credentials, 429, timeout, TLS, retries exhausted, wrong shape)."""
    failure = classify(exc)
    if failure is None:
        return None, None
    if isinstance(failure, UnexpectedResponseError) or isinstance(failure, CredentialsError):
        return None, failure
    if failure.status is not None and failure.status >= 500:
        return "did not answer (HTTP {} after the SDK's retries): not listed - re-run".format(failure.status), None
    if _closed(failure, exc):
        return "not listed: " + _closed_text(failure), None
    if failure.transport == "connect":
        return "did not answer (connection failed): not listed - re-run", None  # no retry claim
    return None, failure


# -- Get IMC Incident -------------------------------------------------------------------------------------------------


COUNTS_UNAVAILABLE = "counts unavailable (shape changed)"


def _counts_problem(incident: dict[str, Any]) -> str | None:
    """Why the incident's counts cannot be read (``_check_counts``'s message, key names only), or None."""
    try:
        _check_counts(incident)
    except UnexpectedResponseError as exc:
        return str(exc)
    return None


def _counts_text(incident: dict[str, Any]) -> str:
    """``N match(es)`` - or ``COUNTS_UNAVAILABLE`` when the counts block moved: Get IMC Incident shows such an incident
    but never states "0 match(es)" as fact."""
    if _counts_problem(incident) is not None:
        return COUNTS_UNAVAILABLE
    return "{} match(es)".format(_counts(incident)[0])


def _insight_content(masked: dict[str, Any]) -> str:
    rule = _rule(masked)
    _, by = _counts(masked)
    fired = ", ".join(f"{key}: {count}" for key, count in by.items() if count)
    counts = "{}{}.".format(_counts_text(masked), f" ({fired})" if fired and _counts_problem(masked) is None else "")
    parts = [
        "Group-IB IMC incident #{} ({}) of rule {} ({}): status {}, priority {}, scoring {}.".format(
            masked.get("number"),
            masked.get("id"),
            rule.get("name") or "(unnamed)",
            rule.get("id") or "no rule id",
            masked.get("status"),
            rule.get("priority"),
            rule.get("scoring"),
        ),
        "Window {} - {}.".format(masked.get("windowStart"), masked.get("windowEnd")),
        counts,
    ]
    link = portal_link(masked.get("id"))
    if link:
        parts.append(f"Portal: {link}")
    return " ".join(parts)


def run_get_imc_incident() -> None:
    """Body of ``Get IMC Incident``: the id, one GET, the incident (masked when the switch is on), the AI summary (or
    `available: false`), a case
    insight without summary text, the result."""

    siemplify = SiemplifyAction()
    siemplify.script_name = Config.GC_GET_IMC_INCIDENT_SCRIPT_NAME
    out: dict[str, Any] = {"id": None, "found": False, "incident": {}, "ai_summary": _ai_summary({}), "notes": []}

    def finish(message: str, result_value: bool, status: str) -> None:
        siemplify.result.add_result_json(out)
        siemplify.end(message, result_value=result_value, execution_state=status)

    try:
        incident_id = incident_id_param(siemplify.extract_action_param(param_name=PARAM_INCIDENT_ID, print_value=True))
        mask = siemplify.extract_action_param(
            param_name=PARAM_MASK, default_value=MASK_DEFAULT, input_type=bool, print_value=False
        )
        siemplify.LOGGER.info(
            "{}: {}".format(PARAM_MASK, "on" if mask else "off")
        )  # one line per run states the switch
        out["id"] = incident_id
        username, api_key, api_url, verify_ssl = GIBConnector(siemplify).credentials()
        poller = build_imc_poller(username, api_key, api_url, verify_ssl)
    except Exception as exc:  # noqa: BLE001 - set-up only: parameters and credentials, no API call
        siemplify.LOGGER.error("{}\n{}".format(exc, traceback.format_exc()))
        finish(str(exc), False, EXECUTION_STATE_FAILED)
        return

    siemplify.LOGGER.info("Get IMC Incident: {}".format(incident_id))
    try:
        incident = fetch_incident(poller, incident_id, {"proven": False})
    except Exception as exc:  # noqa: BLE001 - only API/SDK failures are translated, see classify()
        message = _failure_message(exc)
        if message is None:
            raise
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return

    if incident is None:
        out["notes"].append(NOT_FOUND_NOTE)
        siemplify.LOGGER.info("Get IMC Incident: {} - HTTP 404, no such incident".format(incident_id))
        finish(
            f"No such incident: {incident_id} answered HTTP 404 ({NOT_FOUND_NOTE}).", False, EXECUTION_STATE_COMPLETED
        )
        return

    masked = cap_strings(bound_lists(maybe_mask(incident, IMC_COLLECTION, mask)))
    out.update({"found": True, "incident": masked, "ai_summary": _ai_summary(masked)})
    if not out["ai_summary"]["available"]:
        out["notes"].append(NO_SUMMARY_NOTE)
    cap_mb = getattr(siemplify, "max_json_result_size", 15) or 15
    if _sdk_size(out) > cap_mb * 1_048_576 * RESULT_SIZE_SHARE:
        out["incident"] = {}
        out["ai_summary"]["description"] = None
        out["notes"].append(OMITTED_NOTE)
        siemplify.LOGGER.warn(
            "Result JSON would exceed the platform's size limit: the incident body is omitted, the summary kept"
        )
    problem = _counts_problem(masked)
    if problem is not None:
        out["notes"].append("{}: {}".format(COUNTS_UNAVAILABLE, problem))
        siemplify.LOGGER.warn(
            "Get IMC Incident: {} - the incident's matchCounts block moved: {}".format(incident_id, COUNTS_UNAVAILABLE)
        )
    rule = _rule(masked)
    siemplify.LOGGER.info(
        "Get IMC Incident: {} - found, rule {}, {}".format(incident_id, rule.get("id"), _counts_text(masked))
    )
    siemplify.create_case_insight(
        triggered_by=Config.PROVIDER_NAME,
        title="IMC incident #{}: {}".format(masked.get("number"), rule.get("name") or "(unnamed rule)"),
        content=_insight_content(masked),
        entity_identifier="",
        severity=0,
        insight_type=0,
    )
    finish(
        "Got IMC incident #{} ({}): {}, status {}.".format(
            masked.get("number"), incident_id, _counts_text(masked), masked.get("status")
        ),
        True,
        EXECUTION_STATE_COMPLETED,
    )


# -- List IMC Incident Matches
# ------------------------------------------------------------------------------------------


def run_list_imc_incident_matches() -> None:
    """Body of ``List IMC Incident Matches``: the incident (its counts are the baseline), one DESC walk per selected
    collection bounded by `Max matches per collection` and the time budget, reconciled against the counts."""

    siemplify = SiemplifyAction()
    siemplify.script_name = Config.GC_LIST_IMC_MATCHES_SCRIPT_NAME
    out: dict[str, Any] = {
        "id": None,
        "found": False,
        "collections": [],
        "summary": {"total_reported": 0, "total_listed": 0},
        "notes": [],
    }

    def finish(message: str, result_value: bool, status: str) -> None:
        siemplify.result.add_result_json(out)
        siemplify.end(message, result_value=result_value, execution_state=status)

    try:
        incident_id = incident_id_param(siemplify.extract_action_param(param_name=PARAM_INCIDENT_ID, print_value=True))
        wanted = collections_param(siemplify.extract_action_param(param_name=PARAM_COLLECTIONS, print_value=True))
        limit = _int_param(siemplify, PARAM_MAX_MATCHES, MAX_MATCHES_DEFAULT, 1, MAX_MATCHES_CAP)
        out["id"] = incident_id
        username, api_key, api_url, verify_ssl = GIBConnector(siemplify).credentials()
        poller = build_imc_poller(username, api_key, api_url, verify_ssl)
    except Exception as exc:  # noqa: BLE001 - set-up only
        siemplify.LOGGER.error("{}\n{}".format(exc, traceback.format_exc()))
        finish(str(exc), False, EXECUTION_STATE_FAILED)
        return

    deadline = action_budget(siemplify)
    siemplify.LOGGER.info("List IMC Incident Matches: {} (bound {} per collection)".format(incident_id, limit))
    try:
        incident = fetch_incident(poller, incident_id, {"proven": False})
    except Exception as exc:  # noqa: BLE001
        message = _failure_message(exc)
        if message is None:
            raise
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    if incident is None:
        out["notes"].append(NOT_FOUND_NOTE)
        finish(
            f"No such incident: {incident_id} answered HTTP 404 ({NOT_FOUND_NOTE}).", False, EXECUTION_STATE_COMPLETED
        )
        return
    out["found"] = True

    try:
        targets, zero = targets_of(incident, wanted)
    except UnexpectedResponseError as error:
        siemplify.LOGGER.error(error.action_message)
        finish(error.action_message, False, EXECUTION_STATE_FAILED)
        return
    for key in zero:
        out["notes"].append(NO_MATCHES_NOTE.format(key))
    not_listed: list[str] = []
    for index, (collection, reported) in enumerate(targets):
        row: dict[str, Any] = {
            "collection": collection,
            "route": RESOLUTION_ROUTES[collection],
            "reported": reported,
            "listed": 0,
            "complete": False,
            "evidence": None,
            "note": None,
            "matches": [],
        }
        out["collections"].append(row)
        out["summary"]["total_reported"] += reported
        if deadline is not None and index > 0 and _clock() >= deadline:
            row["evidence"] = "not listed"
            row["note"] = (
                "not listed: the time budget was spent before this collection - re-run with Collections naming it"
            )
            out["notes"].append("{}: {}".format(collection, row["note"]))
            continue
        try:
            for info in _walk_matches(poller, incident_id, collection, limit):
                row["matches"].append(_match_row(info))
        except Exception as exc:  # noqa: BLE001 - per-collection or run-level, see _per_collection_failure
            note, error = _per_collection_failure(exc)
            if note is None and error is None:
                raise
            if error is not None:
                message = _with_imc_tail(error).action_message
                siemplify.LOGGER.error(message)
                finish(message, False, EXECUTION_STATE_FAILED)
                return
            if row["matches"]:
                # Pages that arrived before the failure are kept and counted: the row says what it holds.
                note = note.replace("not listed", "listing stopped after {} match(es)".format(len(row["matches"])))
                row["listed"] = len(row["matches"])
                out["summary"]["total_listed"] += row["listed"]
                row["evidence"], row["complete"], row["note"] = "partial", False, note
            else:
                row["evidence"], row["note"] = "not listed", note
                not_listed.append(collection)
            out["notes"].append("{}: {}".format(collection, note))
            siemplify.LOGGER.warn("{}: {}".format(collection, note))
            continue
        listed = len(row["matches"])
        row["listed"] = listed
        out["summary"]["total_listed"] += listed
        if listed >= limit and listed < reported:
            row["evidence"], row["complete"] = "partial", False
        elif listed == 0 and reported > 0:
            row["evidence"], row["complete"] = "unavailable", False
            out["notes"].append("{}: {}".format(collection, EVIDENCE_UNAVAILABLE_NOTE))
            siemplify.LOGGER.warn("{}: {} ({} reported)".format(collection, EVIDENCE_UNAVAILABLE_NOTE, reported))
        else:
            row["evidence"], row["complete"] = "served", listed == reported
            if listed != reported:
                out["notes"].append(
                    "{}: the walk returned {} of {} reported match(es) - the count and the match endpoint "
                    "disagree".format(collection, listed, reported)
                )

    if targets and len(not_listed) == len(targets):
        message = "No collection could be listed for incident {}: {}".format(incident_id, "; ".join(out["notes"]))
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    unavailable = [c["collection"] for c in out["collections"] if c["evidence"] == "unavailable"]
    message = "Listed {} of {} reported match(es) across {} collection(s) of incident {}.".format(
        out["summary"]["total_listed"], out["summary"]["total_reported"], len(targets), incident_id
    )
    if unavailable:
        message += " Evidence unavailable for {} (the API no longer serves those matches).".format(
            ", ".join(unavailable)
        )
    if not_listed:
        message += " Not listed: {}.".format(", ".join(not_listed))
    finish(message, True, EXECUTION_STATE_COMPLETED)


# -- Resolve IMC Matches
# ---------------------------------------------------------------------------------------------------


def _record_id_matches(record: dict[str, Any], pointer: str) -> bool:
    rid = record.get("id")
    if isinstance(rid, list):
        rid = rid[0] if rid else None
    return isinstance(rid, str) and rid == pointer


def _probe_grant(poller: Any, route: str, state: dict[str, Any], limiter: Limiter) -> None:
    """One `user/granted_collections` request per route after its first 404 or 403. Guarded:
    credentials or a 429 are run-level like any lookup's; a 5xx, a dropped or closed connection - or a spent
    budget - leave the grant unverified and the pointer "gone" with a note saying so, never a traceback."""
    left = _budget_left(state.get("deadline"))
    if left is not None and left <= 0:
        state["unverified"].add(route)
        return
    limiter.wait()
    try:
        granted = poller.send_request(endpoint="user/granted_collections")
    except Exception as exc:  # noqa: BLE001 - classified below; unknown errors propagate
        failure = classify(exc)
        if failure is None:
            raise
        if isinstance(failure, CredentialsError) or failure.status == 429:
            raise failure from None
        if (
            (failure.status is not None and failure.status >= 500)
            or failure.transport == "connect"
            or _closed(failure, exc)
        ):
            state["unverified"].add(route)
            return
        raise failure from None
    if isinstance(granted, list) and not any(isinstance(g, dict) and g.get("collection") == route for g in granted):
        state["refused"].add(route)


def _resolve_one(
    poller: Any, collection: str, route: str, pointer: str, state: dict[str, Any], limiter: Limiter
) -> tuple[str, dict[str, Any] | None, str | None]:
    """``(status, record, note)`` for one pointer. Raises an ``IntegrationError`` for run-level failures (401, 429,
    timeout, TLS, retries exhausted). The lookup is paced by the library on the poller's limiter - the action's one
    limiter; only the grant probe waits on it here."""
    try:
        parser = poller.resolve_match(collection, pointer, missing_ok=False)
    except NotFoundException:
        if route == BREACHED_ROUTE:
            # compromised/breached left the grant list while its by-id route
            # still serves records: the grant list cannot speak for it, so its 404 is "gone".
            return "gone", None, GONE_NOTE.format(route)
        if route not in state["probed"]:
            state["probed"].add(route)
            _probe_grant(poller, route, state, limiter)
        if route in state["refused"]:
            return "skipped", None, NOT_GRANTED_NOTE.format(route)
        if route in state["unverified"]:
            return "gone", None, GRANT_UNVERIFIED_NOTE.format(route)
        return "gone", None, GONE_NOTE.format(route)
    except InputException as exc:
        return "skipped", None, "pointer refused by the client ({})".format(str(exc).split(":")[0])
    except ParserException:
        return "failed", None, "{} answered a body that is not a record object".format(route)
    except ResponseTooLarge as exc:
        # core.transport's byte cap: one record larger than the integration reads is this pointer's
        # condition, not the run's.
        return (
            "failed",
            None,
            "{} answered more than the {} MiB safety cap; not resolved".format(route, exc.cap_bytes // (1024 * 1024)),
        )
    except Exception as exc:  # noqa: BLE001 - classified below
        failure = classify(exc)
        if failure is None:
            raise
        if isinstance(failure, UnexpectedResponseError):
            return "failed", None, failure.action_message
        if failure.status == 403:
            if route == BREACHED_ROUTE:
                return "failed", None, BREACHED_FORBIDDEN_NOTE  # never in the grant list: it cannot speak for it
            if route not in state["probed"]:
                state["probed"].add(route)
                _probe_grant(poller, route, state, limiter)
            if route in state["refused"]:
                return "skipped", None, NOT_GRANTED_NOTE.format(route)
            return FORBIDDEN, None, None  # settled after the loop: this record's, or the route's
        if route == BREACHED_ROUTE and (failure.status is None or failure.status >= 500):
            return "failed", None, BREACHED_FAILED_NOTE
        if (failure.status is not None and failure.status >= 500) or failure.transport == "connect":
            return (
                "failed",
                None,
                "{} did not answer (HTTP {} after the SDK's retries)".format(route, failure.status)
                if failure.status
                else "{} did not answer (connection failed)".format(route),
            )
        raise failure from exc
    record = parser.raw_dict
    if not isinstance(record, dict):
        return "failed", None, "{} answered {} instead of a record object".format(route, describe_shape(record))
    if not _record_id_matches(record, pointer):
        return "failed", None, ID_MISMATCH_NOTE
    # Report routes (threat -> hi/threat) are never string-capped; the result-size guard bounds them.
    return "resolved", cap_record(bound_lists(maybe_mask(record, route, state["mask"])), route), None


def run_resolve_imc_matches() -> None:
    """Body of ``Resolve IMC Matches``: the incident, the match pointers of the selected collections (newest first, up
    to
    `Max records`), one paced by-id lookup per pointer, masked with the TI route's rules; the lookup is the unit."""

    siemplify = SiemplifyAction()
    siemplify.script_name = Config.GC_RESOLVE_IMC_MATCHES_SCRIPT_NAME
    out: dict[str, Any] = {
        "id": None,
        "found": False,
        "resolved": [],
        "summary": {
            "requested": 0,
            "resolved": 0,
            "gone": 0,
            "failed": 0,
            "skipped": 0,
            "cap": MAX_RECORDS_DEFAULT,
            "cap_reached": False,
        },
        "notes": [],
    }

    def finish(message: str, result_value: bool, status: str) -> None:
        siemplify.result.add_result_json(out)
        siemplify.end(message, result_value=result_value, execution_state=status)

    try:
        incident_id = incident_id_param(siemplify.extract_action_param(param_name=PARAM_INCIDENT_ID, print_value=True))
        wanted = collections_param(siemplify.extract_action_param(param_name=PARAM_COLLECTIONS, print_value=True))
        cap = _int_param(siemplify, PARAM_MAX_RECORDS, MAX_RECORDS_DEFAULT, 1, MAX_RECORDS_CAP)
        mask = siemplify.extract_action_param(
            param_name=PARAM_MASK, default_value=MASK_DEFAULT, input_type=bool, print_value=False
        )
        siemplify.LOGGER.info(
            "{}: {}".format(PARAM_MASK, "on" if mask else "off")
        )  # one line per run states the switch
        out["id"], out["summary"]["cap"] = incident_id, cap
        username, api_key, api_url, verify_ssl = GIBConnector(siemplify).credentials()
        # The action's one limiter is the pollers' `rate_limiter`, so
        # ciaops waits on it before the incident read, every match page and every lookup (both pollers share it).
        limiter = Limiter(RESOLVE_RATE_LIMIT_DELAY)
        poller = build_imc_poller(username, api_key, api_url, verify_ssl, limiter=limiter)
    except Exception as exc:  # noqa: BLE001 - set-up only
        siemplify.LOGGER.error("{}\n{}".format(exc, traceback.format_exc()))
        finish(str(exc), False, EXECUTION_STATE_FAILED)
        return

    deadline = action_budget(siemplify)
    siemplify.LOGGER.info("Resolve IMC Matches: {} (cap {})".format(incident_id, cap))
    try:
        incident = fetch_incident(poller, incident_id, {"proven": False})
    except Exception as exc:  # noqa: BLE001
        message = _failure_message(exc)
        if message is None:
            raise
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    if incident is None:
        out["notes"].append(NOT_FOUND_NOTE)
        finish(
            f"No such incident: {incident_id} answered HTTP 404 ({NOT_FOUND_NOTE}).", False, EXECUTION_STATE_COMPLETED
        )
        return
    out["found"] = True

    try:
        targets, zero = targets_of(incident, wanted)
    except UnexpectedResponseError as error:
        siemplify.LOGGER.error(error.action_message)
        finish(error.action_message, False, EXECUTION_STATE_FAILED)
        return
    for key in zero:
        out["notes"].append(NO_MATCHES_NOTE.format(key))
    reported_total = sum(count for _, count in targets)
    # "Named alone" is the operator's explicit choice in `Collections` - not an incident whose only fired collection
    # happens to be breachedDb (one slow attempt per run unless asked for).
    breached_alone = wanted == [IMCCollections.BREACHED_DB]

    # 1. The pointers: newest first, collections by count, until the cap. A walk that answers nothing against a
    #    non-zero count is the evidence cutoff; a 5xx on a walk is that collection's note.
    pointers: list[tuple[str, dict[str, Any]]] = []
    unavailable: list[str] = []
    walk_failed: list[str] = []
    for collection, reported in targets:
        if len(pointers) >= cap:
            break
        if deadline is not None and _clock() >= deadline:
            out["notes"].append("{}: not walked - {}".format(collection, BUDGET_NOTE))
            continue
        before = len(pointers)
        try:
            for info in _walk_matches(poller, incident_id, collection, cap - len(pointers)):
                pointers.append((collection, info))
        except Exception as exc:  # noqa: BLE001
            note, error = _per_collection_failure(exc)
            if note is None and error is None:
                raise
            if error is not None:
                message = _with_imc_tail(error).action_message
                siemplify.LOGGER.error(message)
                finish(message, False, EXECUTION_STATE_FAILED)
                return
            walk_failed.append(collection)
            out["notes"].append("{}: {}".format(collection, note))
            siemplify.LOGGER.warn("{}: {}".format(collection, note))
            continue
        if len(pointers) == before and reported > 0:
            unavailable.append(collection)
            out["notes"].append("{}: {}".format(collection, EVIDENCE_UNAVAILABLE_NOTE))
            siemplify.LOGGER.warn("{}: {} ({} reported)".format(collection, EVIDENCE_UNAVAILABLE_NOTE, reported))
    out["summary"]["requested"] = len(pointers)
    out["summary"]["cap_reached"] = reported_total > cap

    # 2. One paced lookup per pointer; the lookup is the unit.
    state: dict[str, Any] = {
        "probed": set(),
        "refused": set(),
        "unverified": set(),
        "served": set(),  # routes that returned a record in this run (read, or one with another id)
        "forbidden": {},  # route -> the rows whose record answered 403, in order
        "denied": set(),  # routes no longer asked: FORBIDDEN_STREAK_LIMIT 403s and nothing read
        "breached_attempted": False,
        "deadline": deadline,
        "mask": mask,
    }
    breached_poller = None
    run_level: IntegrationError | None = None
    for collection, info in pointers:
        route = RESOLUTION_ROUTES[collection]
        pointer = info.get("collectionItemId")
        row: dict[str, Any] = {
            "collection": collection,
            "route": route,
            "collection_item_id": pointer,
            "status": None,
            "record": None,
            "note": None,
        }
        out["resolved"].append(row)
        if not isinstance(pointer, str) or not pointer:
            row["status"], row["note"] = "skipped", "pointer missing or not a string: nothing to resolve"
            continue
        try:
            Validator.validate_path_segment(pointer, param_name="collectionItemId")
        except InputException:
            row["status"], row["note"] = "skipped", "pointer is not a usable path segment: nothing to resolve"
            continue
        if run_level is not None:
            row["status"], row["note"] = (
                "skipped",
                "not attempted: the run stopped on {}".format(type(run_level).__name__),
            )
            continue
        if route in state["refused"]:
            row["status"], row["note"] = "skipped", NOT_GRANTED_NOTE.format(route)
            continue
        if route in state["denied"]:
            row["status"], row["note"] = "skipped", ROUTE_DENIED_NOTE.format(route, FORBIDDEN_STREAK_LIMIT)
            continue
        left = _budget_left(deadline)
        if left is not None and left <= 0:
            row["status"], row["note"] = "skipped", BUDGET_NOTE
            continue
        lookup_poller = poller
        if route == BREACHED_ROUTE:
            if not BREACHED_RETRIES_SUPPORTED:
                row["status"], row["note"] = "skipped", BREACHED_UNSUPPORTED_NOTE
                continue
            if state["breached_attempted"] and not breached_alone:
                row["status"], row["note"] = "skipped", BREACHED_ONCE_NOTE
                continue
            if left is not None and left < BREACHED_MIN_BUDGET:
                row["status"], row["note"] = "skipped", BREACHED_BUDGET_NOTE
                continue
            if breached_poller is None:
                breached_poller = build_imc_poller(username, api_key, api_url, verify_ssl, retries=0, limiter=limiter)
            lookup_poller = breached_poller
            state["breached_attempted"] = True
        try:
            row["status"], row["record"], row["note"] = _resolve_one(
                lookup_poller, collection, route, pointer, state, limiter
            )
        except IntegrationError as error:
            run_level = _with_imc_tail(error)
            row["status"], row["note"] = "failed", "the run stopped here: {}".format(type(error).__name__)
            siemplify.LOGGER.error(
                "{} on {} (status {}, transport {})".format(type(error).__name__, route, error.status, error.transport)
            )
        if row["status"] == FORBIDDEN:
            refused_rows = state["forbidden"].setdefault(route, [])
            refused_rows.append(row)
            if route not in state["served"] and len(refused_rows) >= FORBIDDEN_STREAK_LIMIT:
                state["denied"].add(route)
            continue  # logged below, with its settled status
        # Only a record that came back proves the route serves this account: a 404 proves nothing about the grant.
        if row["status"] == "resolved" or row["note"] == ID_MISMATCH_NOTE:
            state["served"].add(route)
        siemplify.LOGGER.info("Resolve IMC Matches: {} {} -> {}".format(route, pointer, row["status"]))

    # A 403 is that record's when its route served another record in the run; otherwise it is the route's failure.
    for route, refused_rows in state["forbidden"].items():
        if route in state["served"]:
            status, note = "gone", RECORD_FORBIDDEN_NOTE.format(route)
        elif route in state["unverified"]:
            status, note = "failed", ROUTE_FORBIDDEN_UNVERIFIED_NOTE.format(route)
        else:
            status, note = "failed", ROUTE_FORBIDDEN_NOTE.format(route)
        for row in refused_rows:
            row["status"], row["note"] = status, note
            siemplify.LOGGER.info("Resolve IMC Matches: {} {} -> {}".format(route, row["collection_item_id"], status))

    # 3. Summary, size guard, outcome.
    for row in out["resolved"]:
        out["summary"][row["status"]] = (
            out["summary"].get(row["status"], 0) + 1
            if row["status"] in ("resolved", "gone", "failed", "skipped")
            else out["summary"].get(row["status"], 0)
        )
    cap_mb = getattr(siemplify, "max_json_result_size", 15) or 15
    budget_bytes = cap_mb * 1_048_576 * RESULT_SIZE_SHARE
    for row in reversed(out["resolved"]):  # newest-last dropped first until the result fits
        if _sdk_size(out) <= budget_bytes:
            break
        if row["record"] is not None:
            row["record"], row["note"] = None, RECORD_OMITTED_NOTE
            if RECORD_OMITTED_NOTE not in out["notes"]:
                out["notes"].append(RECORD_OMITTED_NOTE)
    summary = out["summary"]
    if run_level is not None:
        message = run_level.action_message + " Resolved {} of {} match(es) before the failure, cap {}.".format(
            summary["resolved"], summary["requested"], cap
        )
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    if summary["requested"] == 0:
        if walk_failed and not unavailable:
            message = "No match could be listed for incident {}: {}".format(
                incident_id, "; ".join(n for n in out["notes"])
            )
            siemplify.LOGGER.error(message)
            finish(message, False, EXECUTION_STATE_FAILED)
            return
        if unavailable:
            finish(
                "No match resolved for incident {}: {} - {}.".format(
                    incident_id, ", ".join(unavailable), EVIDENCE_UNAVAILABLE_NOTE
                ),
                False,
                EXECUTION_STATE_COMPLETED,
            )
            return
        finish(
            "No matches reported for incident {} in the selected collection(s).".format(incident_id),
            False,
            EXECUTION_STATE_COMPLETED,
        )
        return
    if summary["resolved"] == 0 and summary["gone"] == 0:
        notes = sorted({row["note"] for row in out["resolved"] if row["note"]})
        unresolved = [row for row in out["resolved"] if row["status"] != "resolved"]
        if unresolved and all(row["note"] in _BREACHED_NOTES for row in unresolved):
            message = BREACHED_ONLY_MESSAGE.format(incident_id, "; ".join(notes))
            siemplify.LOGGER.warn(message)
            finish(message, False, EXECUTION_STATE_COMPLETED)
            return
        message = "Nothing resolved for incident {}: {} match(es) {}: {}".format(
            incident_id, summary["requested"], "skipped or failed", "; ".join(notes)
        )
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    message = "Resolved {} of {} match(es), cap {}{}; gone {}, failed {}, skipped {}.".format(
        summary["resolved"],
        summary["requested"],
        cap,
        " (cap reached)" if summary["cap_reached"] else "",
        summary["gone"],
        summary["failed"],
        summary["skipped"],
    )
    if unavailable:
        message += " Evidence unavailable for {}.".format(", ".join(unavailable))
    finish(message, summary["resolved"] > 0, EXECUTION_STATE_COMPLETED)
