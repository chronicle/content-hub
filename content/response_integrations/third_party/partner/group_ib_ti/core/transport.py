"""The transport under every Group-IB poller this integration builds,
on ciaops 3.4.0's retry policy and time budget.

What ciaops 3.4.0 carries and this module uses as it is:

- **the retry policy**: ``CappedTransportMixin`` hooks into the library's ``_mount_policy``, so every mount - the
poller's
  own, a later ``set_retry_policy``, a route policy - is the library's ``SafeRetry`` for the poller's ``RetryPolicy``
  (``Retry-After`` capped, a body cut short read again, a write sent once), under an adapter that also carries the cap;
- **the time budget**: a run's deadline (``set_deadline``) becomes ``total_timeout`` on every request the poller sends -
  the library's generators send through the same public ``send_request`` - so no attempt, pause or body read runs past
  it, the first attempt included. A request a caller still sends after the
  deadline gets one attempt's time (``PAST_DEADLINE_SECONDS``). A connector sets its deadline on the poller, the run
  then keeps what it consumed and saves its cursor; Search
  Compromised Email and Search TI set the end of each entity's slice before its lookups and restore the run's lookup
  deadline after the entity loop; the other actions set none.

What the library does not have, and stays here:

- **a response byte cap** on the routes whose single answers can be huge (``osi/public_leak``: tens of MB for a page,
  and over ten for a single record). The library reads a body whole
  (``BodyRetryAdapter._read_body``); ``CappedAdapter`` overrides that read for the capped routes: chunk by chunk
  (decompressed - the answer is gzip + chunked, without Content-Length), stopping once it passes the cap, or once the
  run's deadline or the request's budget is spent. A decoding error or a dropped connection propagates unchanged, so the
  library's own re-send loop around the read still runs.

A poller can carry extra route caps of its own (``add_byte_caps``): the TI Collection Connector adds
``CONNECTOR_BYTE_CAPS`` (``osi/vulnerability`` 32 MiB); the actions keep ``RESPONSE_BYTE_CAPS`` unchanged.

Every poller also gets the log filter (``install_query_redaction``, on the ``ciaops`` and ``urllib3`` loggers and their
children): a ``q=``, ``ip=`` or ``domain=`` value (the ``utils/graph`` lookups) and any ``email:`` field form are
rewritten to ``<redacted>`` before a library line is emitted. ciaops 3.4.0 builds its own lines and messages without the
query and filters three urllib3 loggers during its requests; this filter stays as the backstop for the loggers and the
records that one does not see. Lines this integration logs itself never carry a value.

``ResponseTooLarge`` carries the route, the page size, the cap and how much was read - never a body byte. It is an
``IntegrationError`` and deliberately not a ``requests`` exception: ciaops wraps those into a ``ConnectionException``,
and its adapter would send the request again.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from typing import Any
from urllib.parse import parse_qs, urlparse

from ciaops.const import RequestConsts
from ciaops.transport.adapter import (  # noqa: PLC2701 - private in ciaops 3.4.0, pinned by a test
    BodyRetryAdapter,
    _close_connection,
)
from ciaops.transport.budget import remaining_time
from ciaops.transport.retry import SafeRetry

from .errors import IntegrationError

MIB = 1024 * 1024
# Route prefix (the path after the API base) -> the most decompressed bytes one answer may have. 32 MiB is about twice a
# large page of 10; peak memory while ciaops parses it is ~3-9x the body (the bytes, the
# decoded str, the parsed strings) - at most ~300 MB at the cap.
# `utils/graph` (Get WHOIS) at 8 MiB - one registry allocation can answer over 100 MB of
# registry history, normal answers are far below the cap.
RESPONSE_BYTE_CAPS: dict[str, int] = {"osi/public_leak": 32 * MIB, "utils/graph": 8 * MIB}
# Caps only the TI Collection Connector's poller adds (`add_byte_caps`); the actions keep
# RESPONSE_BYTE_CAPS. osi/vulnerability at 32 MiB: a 25-record page of the hunting view can come close to it and a
# single record can weigh several MB; above the cap FeedWalk steps down (10, 3, 1) and a
# single record over it becomes the placeholder.
CONNECTOR_BYTE_CAPS: dict[str, int] = {"osi/vulnerability": 32 * MIB}
# Route prefix -> how often a body that failed part-way is read again. The library's
# policy reads it again three times (pauses 2, 4, 8 s); `osi/public_leak` answers the server closes at ~60 s would cost
# four closed downloads in a row in an action that sets no deadline. One re-read covers a transient drop.
ROUTE_BODY_RETRIES: dict[str, int] = {"osi/public_leak": 1}
# The graph answers' history keys: what precedes the first of them is the part of a capped answer that can still be used
# (an IP's range and provider, a domain's whole current record).
GRAPH_HISTORY_KEYS = ("whois_history", "whoisHistory")
_JSON_WS = " \t\n\r"
READ_CHUNK = MIB

# The text a deadline stop used to carry through urllib3/requests/ciaops (`errors.classify` still reads it;
# since ciaops 3.4.0 the stop is the library's, named by the exception's kind "total_timeout").
DEADLINE_MARKER = "Group-IB run time budget spent"
# What a request sent after the run's deadline may take in all: one attempt's read timeout (ciaops's default, 120 s).
PAST_DEADLINE_SECONDS = float(RequestConsts.TIMEOUT)

# The top-level cursor of a TI feed page precedes `items` (key order: count, seqUpdate, items).
# Anchored at the start of the body, so a `seqUpdate` inside an item can never be taken for it.
_TOP_CURSOR = re.compile(rb'\A\s*\{\s*"count"\s*:\s*-?\d+\s*,\s*"seqUpdate"\s*:\s*(\d+)\s*,\s*"items"\s*:')


def _now() -> float:
    # The package-wide monotonic clock tests swap (core.feed._clock), looked up at call time; a module-level import
    # would be circular (core.feed imports this module).
    from .feed import _clock  # noqa: PLC0415

    return _clock()


class ResponseTooLarge(IntegrationError):
    """A capped route answered more than its cap (``reason="size"``) or was still arriving at the run's deadline
    (``reason="deadline"``). ``top_seq`` is the page's top-level cursor when the bytes read show it."""

    kind = "too_large"
    candidate: str | None = None  # set by the Get WHOIS domain walk: the name whose answer was too large

    def __init__(
        self,
        route: str,
        limit: int | None,
        cap_bytes: int,
        read_bytes: int,
        reason: str,
        *,
        top_seq: int | None = None,
        head: dict[str, Any] | None = None,
    ) -> None:
        page = "page size {}".format(limit) if limit is not None else "no page size"
        if reason == "deadline":
            message = "{}: the run's time budget ran out while the response was arriving ({}); it was not used".format(
                route, page
            )
        else:
            message = "{} answered more than the {} MiB safety cap ({}); the response was not read".format(
                route, cap_bytes // MIB, page
            )
        super().__init__(message, transport="too_large")
        self.route = route
        self.limit = limit
        self.cap_bytes = cap_bytes
        self.read_bytes = read_bytes
        self.reason = reason
        self.top_seq = top_seq
        # The complete top-level fields that arrived before the first history key (graph routes only).
        # Data, never part of the message.
        self.head = head if head is not None else {}


def graph_head(prefix: bytes) -> dict[str, Any]:
    """The top-level fields of a cut JSON object that arrived complete before the first ``GRAPH_HISTORY_KEYS`` key;
    ``{}`` when the body is not an object. A value cut by the cap is not included."""
    text = prefix.decode("utf-8", errors="ignore")
    decoder = json.JSONDecoder()

    def skip(i: int) -> int:
        while i < len(text) and text[i] in _JSON_WS:
            i += 1
        return i

    i = skip(0)
    if i >= len(text) or text[i] != "{":
        return {}
    i += 1
    head: dict[str, Any] = {}
    while True:
        i = skip(i)
        if i >= len(text) or text[i] != '"':
            break
        try:
            key, i = decoder.raw_decode(text, i)
        except ValueError:
            break
        i = skip(i)
        if i >= len(text) or text[i] != ":" or key in GRAPH_HISTORY_KEYS:
            break
        i = skip(i + 1)
        try:
            value, i = decoder.raw_decode(text, i)
        except ValueError:
            break
        i = skip(i)
        if i >= len(text) or text[i] not in ",}":
            break  # a value is complete only once its separator arrived (a number could still be growing)
        head[key] = value
        if text[i] == "}":
            break
        i += 1
    return head


# The library loggers' lines (ciaops's "Request to ... failed: <urllib3 text>", urllib3's "Retrying ...
# <path?query>") carry the request's query - the searched value. A filter rewrites every `q=`, `ip=` and `domain=`
# value,
# and any `email:` field form, before the line is emitted.
# The utils/graph lookups carry their value as ip= / domain=, redacted the same way.
_QUERY_IN_LOG = re.compile(r"(?<![A-Za-z0-9_])(q|ip|domain)=[^&\s'\")]*")
_EMAIL_FORM_IN_LOG = re.compile(r"email(?::|%3[Aa])[^&\s'\")]*")
REDACTED_QUERY = r"\1=<redacted>"
LIBRARY_LOGGERS = ("ciaops", "urllib3")


def redact_query(text: str) -> str:
    return _EMAIL_FORM_IN_LOG.sub("<redacted>", _QUERY_IN_LOG.sub(REDACTED_QUERY, text))


class QueryRedactionFilter(logging.Filter):
    """Rewrites a library log record's message with its query values redacted; never drops a record."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - a record that cannot format is left to the handler, as before
            return True
        redacted = redact_query(message)
        if redacted != message:
            record.msg, record.args = redacted, None
        return True


_REDACTION = QueryRedactionFilter()


def install_query_redaction() -> None:
    """Attach the filter to the ``ciaops`` and ``urllib3`` loggers and to every child logger that exists: a logger's
    filters see only the records logged on it, not the ones its children propagate. Idempotent; called whenever a poller
    mounts its transport (every poller this integration builds)."""
    names = [
        name
        for name in logging.Logger.manager.loggerDict
        if any(name == p or name.startswith(p + ".") for p in LIBRARY_LOGGERS)
    ]
    for name in {*LIBRARY_LOGGERS, *names}:
        logger = logging.getLogger(name)
        if _REDACTION not in logger.filters:
            logger.addFilter(_REDACTION)


class DeadlineHolder:
    """The run's deadline (a ``core.feed._clock`` value), shared by a poller and its adapters; ``None`` means no
    deadline (most actions)."""

    def __init__(self) -> None:
        self.deadline: float | None = None


def capped_route(url: str, caps: dict[str, int]) -> tuple[str, int] | None:
    """``(route, cap)`` when ``url``'s path is under a capped route prefix, else ``None``."""
    path = urlparse(url).path
    for prefix, cap in caps.items():
        marker = "/" + prefix.strip("/")
        if marker + "/" in path or path.endswith(marker):
            return prefix, cap
    return None


def _limit_of(url: str) -> int | None:
    values = parse_qs(urlparse(url).query).get("limit")
    try:
        return int(values[-1]) if values else None
    except ValueError:
        return None


class CappedAdapter(BodyRetryAdapter):
    """ciaops's adapter (its re-send of a failed body and its time budget included) with the byte cap and the run's
    deadline in the body read of the capped routes."""

    chunk_size = READ_CHUNK

    def __init__(
        self,
        *args: Any,
        deadline_holder: DeadlineHolder | None = None,
        caps: dict[str, int] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.deadline_holder = deadline_holder or DeadlineHolder()
        self.caps = dict(RESPONSE_BYTE_CAPS if caps is None else caps)

    def _read_body(self, response: Any) -> None:  # the library declares it static and calls it on the instance
        """The library's body read, replaced on a capped route: read in chunks, stop past the cap, at the run's deadline
        or when the request's time budget is spent. Called by ``BodyRetryAdapter.send`` after the headers arrived."""
        url = response.url.decode("utf-8") if isinstance(response.url, bytes) else str(response.url or "")
        capped = capped_route(url, self.caps)
        if capped is None:
            BodyRetryAdapter._read_body(response)  # noqa: SLF001 - the library's own read, budget timer included
            return
        route, cap = capped
        limit = _limit_of(url)
        declared = response.headers.get("Content-Length")
        # On utils/graph the declared length is not trusted to refuse early - the part before
        # the cap carries the range and provider (the head), so the body is streamed up to the cap instead.
        if declared is not None and declared.isdigit() and int(declared) > cap and not route.startswith("utils/graph"):
            response.close()
            raise ResponseTooLarge(route, limit, cap, 0, "size")
        # The library's guard for a body that stops arriving mid-chunk: a socket timeout only limits the time between
        # bytes, so a timer closes the connection when the request's budget (the run's deadline) runs out.
        spent = threading.Event()
        timer = None
        left = remaining_time()
        if left is not None:

            def stop_reading() -> None:
                spent.set()
                _close_connection(response)

            timer = threading.Timer(max(left, 0.0), stop_reading)
            timer.daemon = True
            timer.start()
        chunks: list[bytes] = []
        read = 0
        deadline = self.deadline_holder.deadline
        try:
            # iter_content decompresses; a corrupt gzip body raises ContentDecodingError here and a dropped connection a
            # ChunkedEncodingError / ConnectionError - the library's send() reads the answer again on both.
            for chunk in response.iter_content(self.chunk_size):
                chunks.append(chunk)
                read += len(chunk)
                if read > cap:
                    top = _TOP_CURSOR.match(chunks[0][:4096] if chunks else b"")
                    response.close()
                    head = graph_head(b"".join(chunks)) if route.startswith("utils/graph") else {}
                    raise ResponseTooLarge(
                        route, limit, cap, read, "size", top_seq=int(top.group(1)) if top else None, head=head
                    )
                left = remaining_time()
                if spent.is_set() or (deadline is not None and _now() >= deadline) or (left is not None and left <= 0):
                    response.close()
                    raise ResponseTooLarge(route, limit, cap, read, "deadline")
        except ResponseTooLarge:
            raise
        except Exception:
            if not spent.is_set():
                raise
            raise ResponseTooLarge(route, limit, cap, read, "deadline") from None
        finally:
            if timer is not None:
                timer.cancel()
        if spent.is_set():
            raise ResponseTooLarge(route, limit, cap, read, "deadline")
        response._content = b"".join(chunks)  # noqa: SLF001 - what requests' own .content sets; pinned by a test
        response._content_consumed = True  # noqa: SLF001


class CappedTransportMixin:
    """Mount ``CappedAdapter`` wherever ciaops mounts its transport, and hold every request to the run's deadline.

    ``Poller.__init__`` mounts before any subclass ``__init__`` runs, so the holder is created here on first use and
    only
    class-level constants are read. A later mount (``set_retry_policy``, a route policy) keeps the same
    holder and the same caps."""

    def _holder(self) -> DeadlineHolder:
        holder = self.__dict__.get("_deadline_holder")
        if holder is None:
            holder = DeadlineHolder()
            self.__dict__["_deadline_holder"] = holder
        return holder

    def _mount_policy(self, policy: Any, prefixes: Any, methods: Any = None) -> None:
        """ciaops's mount hook (``Poller._mount_policy``, 3.4.0): the same ``SafeRetry`` and body re-send settings the
        library mounts for ``policy``, under the capped adapter."""
        install_query_redaction()
        holder = self._holder()
        retry = SafeRetry.from_policy(policy, self.REPEATABLE_METHODS if methods is None else methods)
        for prefix in prefixes:
            self._session.mount(
                prefix,
                CappedAdapter(
                    max_retries=retry,
                    resend_methods=retry.allowed_methods,
                    body_retries=policy.body_retries,
                    body_backoff=policy.body_backoff,
                    identity_on_decode_error=policy.identity_on_decode_error,
                    deadline_holder=holder,
                    caps=self.__dict__.get("_byte_caps"),
                ),
            )

    def send_request(self, endpoint: str, *args: Any, **kwargs: Any) -> Any:
        """Every request of the poller - the library's generators and walks send through here too - gets the time the
        run's deadline leaves as its ``total_timeout``; a shorter budget of the caller's own wins.

        A request the caller still sends once the deadline has passed (a first entity's lookup, the grant read that
        proves the key: decided per action) gets ``PAST_DEADLINE_SECONDS``: one attempt's time,
        as a budget for the whole request - its repeats and pauses included."""
        deadline = self._holder().deadline
        if deadline is not None:
            left = deadline - _now()
            if left <= 0:
                left = PAST_DEADLINE_SECONDS
            own = kwargs.get("total_timeout")
            kwargs["total_timeout"] = left if own is None else min(own, left)
        return super().send_request(endpoint, *args, **kwargs)

    def limit_body_rereads(self) -> None:
        """Mount ``ROUTE_BODY_RETRIES`` - the poller's own policy with fewer re-reads of a
        body that failed - on the routes whose large answers the server closes part-way. Through the library's public
        ``set_retry_policy(routes=...)``, which mounts through ``_mount_policy``: the cap stays on the route's adapter.
        A poller whose policy already re-reads less (``RetryPolicy.none()``) is left as it is. Called by the two
        factories (``PlaybookAdapter``, ``build_imc_poller``) for every poller the integration builds."""
        policy = self.retry_policy
        for route, rereads in ROUTE_BODY_RETRIES.items():
            if policy.body_retries > rereads:
                self.set_retry_policy(policy.replace(body_retries=rereads), routes=[route])

    def add_byte_caps(self, caps: dict[str, int]) -> None:
        """Extra route caps for this poller only, on top of ``RESPONSE_BYTE_CAPS``; kept by a later
        mount. Other pollers (the actions') are not affected."""
        merged = {**RESPONSE_BYTE_CAPS, **(self.__dict__.get("_byte_caps") or {}), **caps}
        self.__dict__["_byte_caps"] = merged
        for adapter in self._session.adapters.values():
            if isinstance(adapter, CappedAdapter):
                adapter.caps = dict(merged)

    @property
    def deadline_holder(self) -> DeadlineHolder:
        return self._holder()

    def set_deadline(self, deadline: float | None) -> None:
        """The run's deadline (a ``core.feed._clock`` value): no request starts, repeats or keeps reading past it."""
        self._holder().deadline = deadline


__all__ = [
    "CONNECTOR_BYTE_CAPS",
    "DEADLINE_MARKER",
    "PAST_DEADLINE_SECONDS",
    "RESPONSE_BYTE_CAPS",
    "ROUTE_BODY_RETRIES",
    "CappedAdapter",
    "CappedTransportMixin",
    "DeadlineHolder",
    "QueryRedactionFilter",
    "ResponseTooLarge",
    "capped_route",
    "install_query_redaction",
    "redact_query",
]
