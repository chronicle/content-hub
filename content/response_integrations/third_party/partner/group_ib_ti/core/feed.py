"""Shared feed-paging helpers: build a ciaops feed walk and drain it to the end.

Every script that pages a Group-IB TI feed goes through these functions so the paging rules live in one place:

- filters travel in ``TIRequestParams``;
- the API allows 1 request per second per feed; a library walk paces itself at that (ciaops 3.4.0,
  ``TIRequestConsts.RATE_LIMIT_DELAY``; pinned equal to ``Config.API_RATE_LIMIT_DELAY`` by a test), the connectors'
  own ``FeedWalk`` waits ``Config.API_RATE_LIMIT_DELAY`` itself;
- a walk yields portions until the API answers an empty one, and the cursor to persist is the ``seqUpdate`` of the
  **last** portion, after the loop - never one from inside it.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Iterator
from typing import Any, Callable

from ciaops import TIPoller, TIRequestParams
from ciaops.collections_meta import TICollections
from ciaops.generators.base import Parser
from ciaops.utils import RateLimiter

from .config import Config
from .errors import DrainInterrupted, UnexpectedResponseError, classify
from .transport import MIB, ResponseTooLarge

Extractor = Callable[[Any], list]

# Largest `limit` each feed honours (Group-IB TI API). Over-cap values are not a
# single failure: some feeds cap silently, some answer an empty HTTP 200 that looks like "feed
# exhausted", some 400 or 500, and osi/public_leak drops the connection. So clamp before sending.
# A feed missing here is sent the requested value unchanged.
FEED_LIMITS: dict[str, int] = {
    "apt/threat": 10,
    "hi/threat": 10,
    "apt/threat_actor": 100,
    "hi/threat_actor": 100,
    "hi/analytic": 100,
    "compromised/discord": 100,
    "malware/config": 100,
    "malware/malware": 100,
    "compromised/bank_card_group": 500,
    "compromised/masked_card": 500,
    "compromised/account_group": 500,
    "compromised/access": 500,
    "osi/vulnerability": 500,
    "suspicious_ip/tor_node": 1000,
    "suspicious_ip/vpn": 1000,
    "suspicious_ip/open_proxy": 1000,
    "suspicious_ip/socks_proxy": 1000,
    "suspicious_ip/scanner": 1000,
    "hi/open_threats": 1000,
    "osi/git_repository": 1000,
    "attacks/ddos": 2500,
    "malware/signature": 2500,
    "malware/yara": 2500,
    "compromised/breacheddb": 2500,
    "ioc/primary": 5000,
    "compromised/spd": 10000,
    "malware/cnc": 10000,
    "darkweb/forums": 10000,
    "attacks/phishing_kit": 10000,
    "attacks/deface": 10000,
    "attacks/phishing_group": 10000,
    "compromised/messenger": 10000,
    # Accepts a few hundred, but large pages drop the connection and even pages of 30 are very heavy
    # (`matches` carries the bulk, `data` is cut at 64 KB). 10 keeps a page well inside the
    # transport's 32 MiB cap (core/transport.py).
    "osi/public_leak": 10,
}


# The monotonic clock every deadline in this package is measured against; tests swap it.
_clock = time.monotonic


def clamp_limit(collection: str, limit: int | str | None) -> tuple[int | None, bool]:
    """Return ``(effective_limit, was_clamped)`` for ``limit`` on ``collection``."""
    if limit is None or limit == "":
        return None, False
    requested = int(limit)
    cap = FEED_LIMITS.get(collection)
    if cap is not None and requested > cap:
        return cap, True
    return requested, False


# Feeds whose default hunting scope a `q=` search does not inherit: a value or id search without the parameter runs
# against
# the global feed. Every
# `q=` request on them sends `apply_hunting_rules=1` - never 0 (Get TI Record by ID, Search TI;
# fail closed).
EXPLICITLY_SCOPED: frozenset[str] = frozenset({"attacks/ddos"})


# How a pull reads when the library ended its walk before the feed's end: fixed words, no value.
WALK_STALLED = "{}: the feed's cursor did not advance, so the paging stopped before the end of the answer"


def create_update_walk(
    poller: TIPoller,
    collection: str,
    sequpdate: int | str | None = None,
    *,
    query: str | None = None,
    limit: int | str | None = None,
    date_from: str | None = None,
    apply_hunting_rules: bool = False,
) -> Any:
    """Return a ciaops feed walk (``TIPoller.create_update_walk``, 3.4.0) for ``collection`` with the integration's
    request rules; iterate it for pages.

    ``limit`` is clamped to the feed's server cap (see ``FEED_LIMITS``); the library may send less (its own
    ``COLLECTION_PAGE_LIMITS``) - ``walk.page_size`` is what goes out. ``apply_hunting_rules`` sends
    ``apply_hunting_rules=1`` when true and **omits the parameter** otherwise: ``0`` opens the unscoped research view on
    ``osi/public_leak`` and ``compromised/discord`` (orders of magnitude more data) and is never what a SOAR script
    wants.

    Paging and pacing are the library's: its cursor rule and tie-safe paging per collection, one request a
    second. The walk object, not a bare generator, because only it says why it ended: see ``walk_stalled``.
    """
    effective_limit, _ = clamp_limit(collection, limit)
    request_params = TIRequestParams(
        query=query,
        limit=effective_limit,
        date_from=date_from,
        apply_hunting_rules=1 if apply_hunting_rules else None,
    )
    return poller.create_update_walk(collection_name=collection, request_params=request_params, sequpdate=sequpdate)


def walk_stalled(walk: Any) -> bool:
    """Whether a finished library walk ended before the feed's end. The walks built here set no limit of their own, so
    any ``stop_reason`` is the library's: a page whose cursor cannot move the next request past it (repeated, missing,
    ``0`` without a cursor sent, or one an earlier request sent), or a page that counts records and carries none. Such
    an end is never "the feed was read to its end"."""
    return getattr(walk, "stop_reason", None) is not None


def is_tie_safe(collection: str) -> bool:
    """Whether the library pages ``collection`` tie-safe by default (``tie_safe="auto"``): after a full page it steps
    back below the boundary and drops what it delivered already, so a page it yields can hold fewer records than the
    server sent."""
    return collection in TICollections.TIED_CURSOR_COLLECTIONS


def risk_score_params(min_score: int | None) -> dict[str, Any] | None:
    """The server-side score filter of ``ioc/primary`` as request parameters (``risk_score=N``: a record is kept when
    its
    highest element score is at least N), spelled by the library's ``TIRequestParams`` (ciaops 3.4.0); ``None`` without
    a threshold. A connector hands it to its ``FeedWalk`` as ``extra_params``, so it is on every feed page and on no
    other request."""
    return TIRequestParams(risk_score=min_score).query_params() if min_score is not None else None


def raw_items(portion: Any) -> list[Any]:
    """Extractor: the untouched ``items`` of a portion."""
    return portion.raw_dict.get("items") or []


def _sequpdate(portion: Any) -> int | str | None:
    return portion.sequpdate


def drain(
    generator: Any,
    extract: Extractor = raw_items,
    *,
    max_records: int | None = None,
    deadline: float | None = None,
    cursor_of: Callable[[Any], Any] = _sequpdate,
) -> tuple[list[Any], int | str | None]:
    """Consume ``generator`` until the feed is empty or a bound is reached.

    Returns ``(records, last_cursor)``: every record ``extract`` produced across the consumed
    portions, and the cursor of the last consumed portion (``None`` when nothing came back) -
    its ``seqUpdate`` by default, or whatever ``cursor_of`` reads (the IMC walk's ``next_sync_token``).
    Persist ``last_cursor`` once, after this call.

    Bounds stop the loop **on a portion boundary**, so the returned cursor always covers every
    returned record and the next run resumes exactly behind it:

    - ``max_records``: stop once at least this many records were collected;
    - ``deadline``: a ``time.monotonic()`` value; stop before fetching the next portion once it
      has passed (a connector must finish inside ``PythonProcessTimeout`` or it saves nothing).
    """
    records: list[Any] = []
    last_cursor: int | str | None = None
    portions = 0
    try:
        for portion in generator:
            records.extend(extract(portion))
            last_cursor = cursor_of(portion)
            portions += 1
            if max_records is not None and len(records) >= max_records:
                break
            if deadline is not None and _clock() >= deadline:
                break
    except Exception as exc:  # noqa: BLE001 - classified below; unknown errors propagate
        error = classify(exc)
        if error is None:
            raise
        # The portions consumed so far are complete and `last_cursor` covers exactly them: hand
        # them to the caller instead of throwing the run away.
        raise DrainInterrupted(records, last_cursor, error, portions=portions) from exc
    return records, last_cursor


# -- tie-safe paging ---------------------------------------------------

# At most this many ids carrying the current top cursor are remembered (in a run, and across runs in the
# `ti_boundary_ids` context property); observed tie groups were 2-8 records.
TIE_SEEN_LIMIT = 50
# Page sizes an oversized answer steps down through - the new records a request asks for, from the first one below
# the current size.
STEP_DOWN = (10, 3, 1)
OVERSIZE_NOTE = "skipped: over the {} MiB safety cap"
# Feeds whose top-level ``seqUpdate`` is not the position to resume from. ``max_item``: the response value is the page
# *minimum* (``darkweb/forums``) - the walk advances on
# the highest item ``seqUpdate`` instead, backing up one with dedup like every feed: forums item values are NOT unique
# (2 tie pairs in 595). Every other feed: the response
# value (= the last item's).
# The table is the library's (``TICollections.cursor_rule``, ciaops 3.4.0) - one source for the rule. FeedWalk
# implements ``response`` and ``max_item``; a test fails when the library names another rule for a feed we walk.
IMPLEMENTED_CURSOR_RULES = frozenset({"response", "max_item"})
CURSOR_RULES: dict[str, str] = {
    name: rule for name in FEED_LIMITS if (rule := TICollections.cursor_rule(name)) != "response"
}

_log = logging.getLogger(__name__)


def _say(log: Any, level: str, message: str) -> None:
    method = getattr(log, level, None) or getattr(log, "warning" if level == "warn" else level)
    method(message)


def _default_id(record: dict[str, Any]) -> str | None:
    if not isinstance(record, dict):
        return None
    value = record.get("id")
    if isinstance(value, list):
        value = value[0] if value else None
    return str(value) if value is not None else None


class FeedWalk:
    """Page ``<collection>/updated`` from ``cursor`` without losing the records that share a ``seqUpdate``.

    The cursor is exclusive and several records can share one ``seqUpdate`` (``osi/public_leak``: groups of 2-8);
    ciaops requests each next page from the previous page's top-level ``seqUpdate``, so a page that ends
    inside such a group skips the rest of it. Here each next page is requested from ``top - 1`` and the records already
    delivered at ``top`` (by id) are dropped. The walk ends when a page brings nothing new; a group larger
    than the page doubles the page once, then takes the exclusive step with a WARNING. ``boundary_ids`` and
    ``top`` describe the last yielded portion - a connector saves both so its next run resumes the same way.

    The parameters are exactly those of ciaops's TI update generator (``seqUpdate``, ``q``, ``limit``,
    ``apply_hunting_rules``; dates are not used by the connectors), sent through ``poller.send_request`` so the
    poller's extra parameters and shape guard apply; the portions are ciaops ``Parser`` objects, as the generator
    yields.

    A response over ``core.transport``'s byte cap is retried with fewer new records (10, 3, 1); a single record over
    the cap becomes one placeholder record (``oversize_skipped``) and the walk moves past it; a read stopped at the
    run's deadline ends the walk with what was yielded (``stopped_by_deadline``).

    ``extra_params`` are the connector's per-collection server filters, sent raw on
    every request - page 2+, the step-down and the oversize re-read included, because they are merged in ``_params``. A
    key the walk sets itself is refused at construction. The IoC connector's ``risk_score`` travels the same way
    (``risk_score_params``).
    """

    OWN_PARAMS = frozenset({"seqUpdate", "limit", "q", "apply_hunting_rules"})

    def __init__(
        self,
        poller: Any,
        collection: str,
        cursor: int | str,
        *,
        limit: int | str,
        query: str | None = None,
        apply_hunting_rules: bool = False,
        boundary_ids: list[str] | None = None,
        id_of: Callable[[Any], str | None] = _default_id,
        log: Any = None,
        extra_params: dict[str, str | int] | None = None,
    ) -> None:
        overlap = sorted(set(extra_params or {}) & self.OWN_PARAMS)
        if overlap:
            raise ValueError(
                "FeedWalk extra_params may not set {}: the walk sets them itself".format(", ".join(overlap))
            )
        self.extra_params: dict[str, str | int] = dict(extra_params or {})
        self.poller = poller
        self.collection = collection
        self.cursor = int(cursor)
        self.base_limit, _ = clamp_limit(collection, limit)
        self.cap = FEED_LIMITS.get(collection)
        self.query = query
        self.apply_hunting_rules = apply_hunting_rules
        self.id_of = id_of
        self.log = log or _log
        seeded = [str(i) for i in (boundary_ids or []) if i is not None][-TIE_SEEN_LIMIT:]
        # With ids stored, the previous run ended on `cursor` = its top: back up one and drop those ids.
        self.top: int | None = self.cursor if seeded else None
        self.boundary_ids: list[str] = list(seeded)
        self.stopped_by_deadline = False
        self._limiter = RateLimiter(Config.API_RATE_LIMIT_DELAY)

    # -- one request ---------------------------------------------------------------------------------------------

    def _params(self, after: int, limit: int) -> dict[str, Any]:
        params: dict[str, Any] = {"seqUpdate": after}
        for key, value in (
            ("q", self.query),
            ("limit", limit),
            ("apply_hunting_rules", 1 if self.apply_hunting_rules else None),
        ):
            if value is not None:
                params[key] = value
        params.update(self.extra_params)  # on every request, the oversize re-read included
        return params

    def _get(self, after: int, limit: int) -> dict[str, Any]:
        self._limiter.wait()  # every request but the first waits its turn - retries included
        return self.poller.send_request(
            endpoint="{}/updated".format(self.collection), params=self._params(after, limit)
        )

    def _clamp(self, limit: int) -> int:
        return min(limit, self.cap) if self.cap else limit

    # -- the walk ------------------------------------------------------------------------------------------------

    def __iter__(self) -> Iterator[Any]:
        seen: set[str] = set(self.boundary_ids)
        after = self.top - 1 if self.top is not None else self.cursor
        step: int | None = None  # new records per request after an oversized answer (None: the base page size)
        doubled_at: int | None = None
        pending_skip: tuple[int, int, int] | None = None  # (position, count from position - 1, ids seen there)
        keys = getattr(self.poller, "_keys", {}).get(self.collection)
        iocs_keys = getattr(self.poller, "_iocs_keys", {}).get(self.collection)
        limit_override: int | None = None
        while True:
            redelivered = len(seen) if (self.top is not None and after == self.top - 1) else 0
            if limit_override is not None:
                limit = limit_override
            elif step is not None:
                limit = self._clamp(redelivered + step)
            else:
                limit = self.base_limit if self.base_limit is not None else 100
            try:
                chunk = self._get(after, limit)
            except ResponseTooLarge as too_large:
                if too_large.reason == "deadline":
                    self.stopped_by_deadline = True
                    _say(self.log, "warn", "{}; the run ends with the records read so far".format(too_large))
                    return
                current = step if step is not None else max(limit - redelivered, 1)
                smaller = next((s for s in STEP_DOWN if s < current), None)
                if smaller is not None:
                    step, limit_override = smaller, None
                    _say(
                        self.log,
                        "warn",
                        "{}; retrying at page size {}".format(too_large, self._clamp(redelivered + smaller)),
                    )
                    continue
                skipped = self._skip_oversized(too_large, seen)
                if skipped is None:
                    raise
                position, stub_chunk = skipped
                delivered = [i for i in (self.id_of(r) for r in stub_chunk["items"]) if i is not None]
                placeholder = any(isinstance(r, dict) and r.get("oversize_skipped") for r in stub_chunk["items"])
                if position == self.top and not placeholder:
                    # Records of this position were delivered before the oversize - keep
                    # their ids, or the next run re-delivers them. Over the remembered limit: remember nothing.
                    # Not on the placeholder branch: the record is still over the cap, and remembered ids
                    # would make the next run resume from position - 1 and meet it again - the placeholder every run.
                    # Remembering nothing resumes past the position, which re-delivers nothing.
                    delivered = list(dict.fromkeys(list(self.boundary_ids) + delivered))
                    delivered = delivered if len(delivered) <= TIE_SEEN_LIMIT else []
                seen = set(delivered)
                self.top, self.boundary_ids = position, delivered[-TIE_SEEN_LIMIT:]
                after = position
                doubled_at, limit_override = None, None
                yield Parser(stub_chunk, keys, iocs_keys)
                continue

            items = chunk.get("items") if isinstance(chunk, dict) else None
            items = items if isinstance(items, list) else []
            top = self._top_of(chunk, items)
            count = chunk.get("count") if isinstance(chunk, dict) else None
            if items and top is not None and top <= after:
                # A non-empty page whose cursor does not move past the one sent would walk backwards (or stall)
                # on a green run; nothing of it is yielded and nothing is saved from it.
                raise UnexpectedResponseError(
                    "{}/updated answered records with a feed position ({}) that does not advance past the one sent "
                    "({}); "
                    "the walk stops and the stored position is kept".format(self.collection, top, after)
                )
            if pending_skip is not None:
                position, count_before, seen_there = pending_skip
                lost = max((count_before or 0) - (count or 0) - seen_there, 0)
                _say(
                    self.log,
                    "warn",
                    "{}: a group of records sharing one feed position ({}) is larger than a page; up to {} may be "
                    "skipped".format(self.collection, position, lost),
                )
                pending_skip = None
            if not items:
                return
            fresh = [r for r in items if self._is_fresh(r, seen)]
            if not fresh:
                more = isinstance(count, int) and count > len(items)
                if not more or self.top is None:
                    return  # only the re-delivered boundary records: the feed is drained
                if doubled_at != self.top:
                    doubled_at = self.top
                    limit_override = self._clamp(limit * 2)
                    if limit_override > limit:
                        continue
                # Still nothing new: the group outgrows any page we may ask for. Take the exclusive step.
                pending_skip = (self.top, count, len(seen))
                after, limit_override = self.top, None
                continue
            limit_override = None
            if top is None:
                top = _seq(items[-1])
            at_top = [self.id_of(r) for r in items if _seq(r) == top and self.id_of(r) is not None]
            if top is not None and top == self.top:
                at_top = list(dict.fromkeys(list(self.boundary_ids) + at_top))
            overflow = len(at_top) > TIE_SEEN_LIMIT
            if overflow:
                # More ids at one position than the walk remembers: backing up one would bring the forgotten ones back
                # as new on every request (and the next run would start there again). Take the exclusive step instead,
                # remember nothing, and say what may be skipped.
                _say(
                    self.log,
                    "warn",
                    "{}: {} records share feed position {}, more than the {} the walk remembers; it takes the "
                    "exclusive "
                    "step and records of that position beyond this page may be skipped".format(
                        self.collection, len(at_top), top, TIE_SEEN_LIMIT
                    ),
                )
                at_top = []
            if top is None:
                # No usable cursor on a page with items: ciaops would stop here too (it reads the top-level value).
                yield Parser({**chunk, "items": fresh}, keys, iocs_keys)
                return
            self.top, self.boundary_ids = top, at_top
            seen = set(at_top)
            # Back up one only when some record sits at the top (compromised/breacheddb items carry no seqUpdate,
            # so nothing can be recognised as re-delivered there - the exclusive step is the only one that ends).
            after = top - 1 if (not overflow and any(_seq(r) == top for r in items)) else top
            doubled_at = None if doubled_at != top else doubled_at
            yield Parser({**chunk, "items": fresh, "seqUpdate": top}, keys, iocs_keys)

    def _top_of(self, chunk: Any, items: list[Any]) -> int | None:
        """The position this page ends at, per ``CURSOR_RULES``; ``None`` when the page carries none."""
        if CURSOR_RULES.get(self.collection) == "max_item":
            seqs = [s for s in (_seq(r) for r in items) if s is not None]
            if seqs:
                return max(seqs)
        raw = chunk.get("seqUpdate") if isinstance(chunk, dict) else None
        try:
            return int(raw) if raw is not None else None
        except (TypeError, ValueError):
            return None

    def _is_fresh(self, record: dict[str, Any], seen: set[str]) -> bool:
        """Not yet delivered: a record is re-delivered only when its id was seen *at the current top* and it still sits
        there (a boundary record updated between runs comes back at a higher seqUpdate and is new). Without a
        seqUpdate on the record (``compromised/breacheddb``) the id alone decides."""
        rid = self.id_of(record)
        if rid is None or rid not in seen:
            return True
        seq = _seq(record)
        return seq is not None and seq != self.top

    def _skip_oversized(self, too_large: ResponseTooLarge, seen: set[str]) -> tuple[int, dict[str, Any]] | None:
        """One record alone is over the cap. With its position read from the response prefix, look once for tie-mates
        (from position - 1, ten records - the oversized record comes back too, so this succeeds only if it no longer
        is), then hand back one placeholder record at that position; ``None`` when the position is unknown (the walk
        then stops visibly)."""
        position = too_large.top_seq
        if position is None:
            _say(
                self.log,
                "error",
                "{}: one record is larger than the {} MiB safety cap and its feed position could not be read; the run "
                "stops here and the next run retries it".format(self.collection, too_large.cap_bytes // MIB),
            )
            return None
        reread_limit = self._clamp(len(seen) + 10)
        try:
            reread = self._get(position - 1, reread_limit)
        except ResponseTooLarge:
            _say(
                self.log,
                "warn",
                "{}: records sharing feed position {} with the oversized one could not be read; they may be "
                "skipped".format(self.collection, position),
            )
        else:
            # The re-read came back under the cap - the record is readable now, and so are its mates. Keep
            # the records at that position (the ones after it come with the next page).
            items = reread.get("items") if isinstance(reread, dict) else None
            mates = [
                r for r in (items if isinstance(items, list) else []) if _seq(r) == position and self._is_fresh(r, seen)
            ]
            if mates:
                listed = items if isinstance(items, list) else []
                if len(listed) >= reread_limit and _seq(listed[-1]) == position:
                    # The re-read page is full and still ends at the position - more records may share it, and
                    # the exclusive step past the position would skip them.
                    _say(
                        self.log,
                        "warn",
                        "{}: the records sharing feed position {} fill the second request's page; records of that "
                        "position "
                        "beyond it may be skipped".format(self.collection, position),
                    )
                else:
                    _say(
                        self.log,
                        "warn",
                        "{}: the record at feed position {} read under the safety cap on a second request; nothing is "
                        "skipped".format(self.collection, position),
                    )
                return position, {**reread, "count": len(mates), "seqUpdate": position, "items": mates}
        _say(
            self.log,
            "error",
            "{}: one record at feed position {} is larger than the {} MiB safety cap; it is skipped (a placeholder "
            "event marks it) and the feed moves past it".format(self.collection, position, too_large.cap_bytes // MIB),
        )
        stub = {
            "id": None,
            "seqUpdate": position,
            "oversize_skipped": True,
            "note": OVERSIZE_NOTE.format(too_large.cap_bytes // MIB),
        }
        return position, {"count": 1, "seqUpdate": position, "items": [stub]}


def _seq(record: dict[str, Any]) -> int | None:
    try:
        return int(record.get("seqUpdate")) if isinstance(record, dict) else None
    except (TypeError, ValueError):
        return None
