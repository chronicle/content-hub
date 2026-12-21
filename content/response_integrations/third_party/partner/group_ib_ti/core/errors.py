"""Turn API and SDK failures into behaviour the scripts can act on.

ciaops raises a ``ConnectionException`` and passes most JSON bodies through regardless of shape. Since
ciaops 3.4.0 the exception says what failed in its attributes (``kind``, ``status_code``); they are read
first and its *text* only where they are unset. Its ``server_message`` and ``body`` are the
server's own text: they may decide, they are never repeated. The scripts need three decisions out of that:

- **credentials** (401/403): tell the operator what to fix, no traceback;
- **unavailable** (429, 5xx, timeouts, retries exhausted, undecodable body): stop cleanly - a
  connector keeps what it consumed and saves its cursor, an action ends FAILED with a short message;
- **unexpected response** (valid JSON, wrong shape): name the shape - type and key names, never
  values - so an API change is diagnosable from the log instead of surfacing as
  ``'NoneType' object is not iterable`` three calls later.

``validate_response`` is applied by ``core.adapter.GroupIBTIPoller`` to every decoded body, so a
feed whose ``items`` key gets renamed fails loudly instead of looking drained.

**What is logged, and what is not.** The records this integration reads hold compromised data - passwords, card
numbers, e-mail addresses - and an exception raised while handling one can carry a piece of it in its text, as can
the server's own error body and the URL of a search. So a failure met while records are read is never reported
with the exception's text, in a log line, an output message or a connector row: it is classified here into one of
the classes above and reported with that class's fixed sentence (``safe_failure_text``), and an unknown error is
reported by its type name and the place it was raised. For the same reason a classified error is raised
``from None``: the original exception, text included, would otherwise be printed with the traceback. The
exception's own text is used only where no record can be involved: a parameter the integration refused itself,
and Ping.
"""

from __future__ import annotations

import re
import ssl
import traceback
from typing import Any

import requests
import urllib3.exceptions
from ciaops.exception import ConnectionException, NotFoundException, ResponseShapeError

_STATUS = re.compile(r"HTTP (?:status code: )?(\d{3})")
# urllib3's text after the retry adapter gave up: "... too many 503 error responses"
_RETRY_STATUS = re.compile(r"too many (\d{3}) error responses")


# Connector-specific wording; an action's run history gets the neutral form (`action_message`).
CONNECTOR_RESUME_TAIL = "; the run stops here and resumes from the saved cursor next time."
# What a failure the integration did not classify is called: its own text can hold a request URL or a record value.
UNKNOWN_FAILURE = (
    "the run stopped on a failure the integration does not classify; its details are not shown here, because they "
    "can hold request or record data"
)


class ParameterError(ValueError):
    """A parameter, or a start condition, the run cannot use. The text is the integration's own and says what to
    change, so it may be shown as it is."""


class IntegrationError(Exception):
    """A failure with a message fit for the action result / connector log."""

    kind = "error"

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        cause: BaseException | None = None,
        transport: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.cause = cause
        # The transport-level class of a failure without an HTTP status: "connect" (network/DNS),
        # "tls", "timeout", "retries" (urllib3 gave up). The search actions tolerate "connect" on one
        # collection after /search answered; the others stay run-level.
        self.transport = transport

    @property
    def user_message(self) -> str:
        return str(self)

    @property
    def action_message(self) -> str:
        """The same message for an action's run history: no talk of a saved cursor or connector log."""
        return str(self).replace(CONNECTOR_RESUME_TAIL, ".")


class CredentialsError(IntegrationError):
    kind = "credentials"


class ApiUnavailableError(IntegrationError):
    kind = "unavailable"


class UnexpectedResponseError(IntegrationError):
    kind = "unexpected_response"


class DrainInterrupted(IntegrationError):
    """A drain stopped on an error after consuming some portions; carries what was consumed."""

    kind = "interrupted"

    def __init__(self, records: list[Any], last_cursor: Any, cause: IntegrationError, *, portions: int = 0) -> None:
        super().__init__(cause.user_message, status=cause.status, cause=cause, transport=cause.transport)
        self.records = records
        self.last_cursor = last_cursor
        self.error = cause
        self.portions = portions  # portions consumed before the error (0 = it failed on the first page)


def safe_failure_text(exc: BaseException) -> str:
    """What a log row may say about a failure: the text of an error the integration worded itself, and a fixed
    sentence for anything else."""
    if isinstance(exc, IntegrationError):
        return exc.user_message
    if isinstance(exc, ParameterError):
        return str(exc)
    return UNKNOWN_FAILURE + _raised_at(exc)


def _raised_at(exc: BaseException) -> str:
    """Where an unclassified failure was raised - file, line and function, which hold no data - so it can be found."""
    frames = traceback.extract_tb(exc.__traceback__)
    if not frames:
        return ""
    last = frames[-1]
    return " (raised in {}, line {}, {})".format(
        last.filename.replace("\\", "/").rsplit("/", 1)[-1], last.lineno, last.name
    )


def status_of(exc: BaseException) -> int | None:
    """The HTTP status of a failure: the exception's own ``status_code`` (ciaops 3.4.0 sets it, after spent retries
    too), else the one its text names."""
    code = getattr(exc, "status_code", None)
    if isinstance(code, int) and not isinstance(code, bool):
        return code
    text = str(exc)
    match = _STATUS.search(text) or _RETRY_STATUS.search(text)
    return int(match.group(1)) if match else None


def classify(exc: BaseException) -> IntegrationError | None:
    """Map an SDK/API exception to an ``IntegrationError``; ``None`` when it is not one of ours.

    ``NotFoundException`` is deliberately **not** classified: whether a 404 is an error depends on
    the caller (a by-id lookup that finds nothing is a normal outcome).
    """
    if isinstance(exc, IntegrationError):
        return exc
    if isinstance(exc, NotFoundException):
        return None
    if isinstance(exc, ResponseShapeError):
        # ciaops 3.4.0 names a body that is not the shape its route returns (it is a ConnectionException too). Its text
        # describes the answer, so it stays in the cause; `validate_response` words the routes this integration reads.
        return UnexpectedResponseError(
            "Group-IB API answered with a body of an unexpected shape.",
            cause=exc,
        )
    if isinstance(exc, ConnectionException):
        kind = getattr(exc, "kind", None)
        if kind == "total_timeout":
            # The request's time budget - the run's deadline, core.transport - ran out: before it was sent, between
            # repeats, or while the answer arrived. Read before the status: a 429 still being retried when the budget
            # ended is the budget's stop, not "unavailable (HTTP 429)".
            return _deadline_stop(exc)
        status = status_of(exc)
        if status in (401, 403):
            return CredentialsError(
                "Group-IB API rejected the credentials (HTTP {}). Check API login, API key and the "
                "account's IP allow-list.".format(status),
                status=status,
                cause=exc,
            )
        if status == 429 or (status is not None and status >= 500):
            return ApiUnavailableError(
                ("Group-IB API unavailable (HTTP {}) after the SDK's retries" + CONNECTOR_RESUME_TAIL).format(status),
                status=status,
                cause=exc,
            )
        text = str(exc)
        if status is not None and 400 <= status < 500:
            # A client error with a parsed status is just that: ciaops quotes the server's 400 body,
            # and a value in it ("certificate.example", "parsing failed: …") must not match the
            # phrase checks below and turn a per-batch 400 into a TLS or network failure. The quoted
            # body itself ("Server said: …" on a 400, "Response: …" on an unlisted status) echoes part
            # of the query value, so only ciaops's own sentence travels.
            return IntegrationError(
                "Group-IB API error: {}".format(_without_server_text(text)), status=status, cause=exc
            )
        # kind "body" is not read here: ciaops gives it to a body that cannot be decompressed (the text says so) and to
        # one whose connection dropped mid-read - that one is a closed connection, below.
        if kind == "not_json" or "JSON decode error" in text or "decompress" in text:
            return UnexpectedResponseError(
                "Group-IB API answered with a body that is not JSON.",
                cause=exc,
            )
        if "Group-IB run time budget spent" in text:  # core.transport.DEADLINE_MARKER (a deadline stop)
            return _deadline_stop(exc)
        # The TLS phrases are read with every request URL and query value stripped, and the
        # exception types count too - an address holding "certificate" cannot turn a drop into a TLS failure.
        tls = (
            kind == "tls" or is_tls(exc) or "SSL" in _without_urls(text) or "certificate" in _without_urls(text).lower()
        )
        if tls and any(marker in text for marker in _TLS_CLOSE_MARKERS):
            # A server closing a TLS connection mid-request is an SSLError too, but not a
            # certificate problem - that wording sent the operator to switch Verify SSL off. Same `tls` transport, so
            # the
            # per-collection tolerances are unchanged; only the words differ. They are neutral about who closed it -
            # "EOF occurred" is also how a handshake cut short by a TLS-inspecting proxy reads - and no claim that the
            # SDK
            # retried it (urllib3's Retry does not cover a close while the body is read).
            return ApiUnavailableError(
                "The Group-IB API, or a proxy on the way, closed the TLS connection (EOF); if every run fails this "
                "way, "
                "check for a TLS-inspecting proxy" + CONNECTOR_RESUME_TAIL,
                cause=exc,
                transport="tls",
            )
        if tls:
            return ApiUnavailableError(
                "TLS handshake with the Group-IB API failed (certificate problem). Check the API URL and "
                "the Verify SSL setting.",
                cause=exc,
                transport="tls",
            )
        if kind == "timeout" or "timed out" in text:
            return ApiUnavailableError(
                "Group-IB API did not answer within the SDK timeout" + CONNECTOR_RESUME_TAIL,
                cause=exc,
                transport="timeout",
            )
        if "Retries exhausted" in text:
            return ApiUnavailableError(
                "Group-IB API kept failing through the SDK's retries" + CONNECTOR_RESUME_TAIL,
                cause=exc,
                transport="retries",
            )
        if kind == "dropped" or (
            (kind == "connect" or "failed:" in text) and any(marker in text for marker in _CLOSED_CONNECTION_MARKERS)
        ):
            # A server that closes the connection is not a network or DNS problem - that text sent the operator the
            # wrong
            # way.
            # Same `connect` transport, so the per-collection tolerances are unchanged.
            return ApiUnavailableError(
                "The connection to the Group-IB API was closed during the request" + CONNECTOR_RESUME_TAIL,
                cause=exc,
                transport="connect",
            )
        if kind in ("connect", "proxy") or "failed:" in text:
            return ApiUnavailableError(
                "Could not connect to the Group-IB API (network or DNS problem). Check the API URL and "
                "outbound connectivity.",
                cause=exc,
                transport="connect",
            )
        return IntegrationError("Group-IB API error: {}".format(text), status=status, cause=exc)
    return None


def _deadline_stop(exc: BaseException) -> ApiUnavailableError:
    return ApiUnavailableError(
        "Group-IB API was still failing when the run's time budget ran out; no further retry was started"
        + CONNECTOR_RESUME_TAIL,
        cause=exc,
        transport="deadline",
    )


def server_said(exc: BaseException, phrase: str) -> bool:
    """Whether the server's own explanation of a failure holds ``phrase`` (case-insensitive): read from the exception's
    ``server_message`` and ``body`` (ciaops 3.4.0), then from its text. For a decision only - that text echoes request
    values live and is never repeated."""
    wanted = phrase.lower()
    return any(
        isinstance(text, str) and wanted in text.lower()
        for text in (getattr(exc, "server_message", None), getattr(exc, "body", None), str(exc))
    )


# What carries a request URL or a query value in a requests / urllib3 / ciaops text - an absolute URL,
# urllib3's "with url: <path?query>", and any bare `q=` value.
_URL_TEXT = re.compile(r"https?://\S+|with url: \S+|(?<![A-Za-z0-9_])q=[^&\s'\")]*")


def _without_urls(text: str) -> str:
    return _URL_TEXT.sub("<url>", text)


def is_tls(exc: BaseException) -> bool:
    """Whether an SSL error type is in ``exc``'s cause / context chain."""

    types = (ssl.SSLError, requests.exceptions.SSLError, urllib3.exceptions.SSLError)
    seen: set[int] = set()
    node: BaseException | None = exc
    while node is not None and id(node) not in seen:
        if isinstance(node, types) or isinstance(getattr(node, "reason", None), types):
            return True
        seen.add(id(node))
        node = node.__cause__ or node.__context__
    return False


# Texts of a connection the server (or something on the way) closed mid-request, as requests/urllib3 word them - the
# same markers as core/report.py and core/imc.py, minus the SSL EOF (that one stays a TLS failure here).
_CLOSED_CONNECTION_MARKERS = (
    "Connection aborted",
    "RemoteDisconnected",
    "Connection broken",
    "ConnectionResetError",
    "connection has been closed",
)
# How a server closing a TLS connection reads inside an SSLError (urllib3 2.x wraps the read's BaseSSLError;
# core/report.py
# meets it on multi-MB downloads).
_TLS_CLOSE_MARKERS = ("connection has been closed", "EOF occurred")


def describe_shape(body: Any) -> str:
    """``null`` / ``list[3]`` / ``dict{count, items, seqUpdate}`` / ``str`` - types and keys only."""
    if body is None:
        return "null"
    if isinstance(body, list):
        return "list[{}]".format(len(body))
    if isinstance(body, dict):
        return "dict{" + ", ".join(sorted(str(k) for k in body)[:12]) + "}"
    return type(body).__name__


# The WHOIS keys a utils/graph/<kind> object carries even for an unknown value (snake_case and camelCase
# copies), each with the type it must have when present (null is allowed: no data). `name` is not one of
# them - a body that keeps `name` but renames `whois` is an API change, not an empty record.
GRAPH_KEYS: dict[str, dict[str, type]] = {
    "ip": {"whois_summary": dict, "whoisSummary": dict, "whois_history": list, "whoisHistory": list},
    "domain": {"whois": list, "whois_history": list},
}
# The registry history keys: present in GRAPH_KEYS only for the "every WHOIS key null" check; never typed or walked.
GRAPH_HISTORY_KEYS = ("whois_history", "whoisHistory")
_TYPE_NAMES = {dict: "an object", list: "a list"}
# `found` is read from one key per kind - an IP's summary, a domain's `whois[]` records - so that key must be
# there (null or empty allowed: no data); a body keeping the other WHOIS key but renaming this one is a renamed
# key, not an empty record. A non-empty IP summary object must carry at least
# one of the summary fields (`core/whois.py` reads exactly them).
GRAPH_SUMMARY_KEYS = ("whois_summary", "whoisSummary")
GRAPH_REQUIRED_KEYS: dict[str, tuple[str, ...]] = {"ip": GRAPH_SUMMARY_KEYS, "domain": ("whois",)}
GRAPH_SUMMARY_FIELDS = ("asn", "country", "netname", "descr", "isp")


_SERVER_TEXT = re.compile(r"\s*(?:Server said:|Response:).*$", re.DOTALL)


# ciaops's cursor rejection quotes the server's detail between the cursor's name and its own advice:
# "the server rejected the pageToken: <detail>. Discard ...".
_CURSOR_DETAIL = re.compile(r"(rejected the \w+): .*?\. (?=Discard)", re.DOTALL)


def _without_server_text(text: str) -> str:
    """ciaops's own sentence, without the server body it appends ("Server said: …" / "Response: …") or the detail it
    quotes in a cursor rejection."""
    text = _CURSOR_DETAIL.sub(r"\1. ", text)
    return _SERVER_TEXT.sub("", text).rstrip() or text.split(".")[0]


def _check_graph_objects(path: str, where: str, objects: list[Any], inner: str = "parsed") -> list[Any]:
    """``objects`` (a ``whois[]``, ``whois_history[]`` or ``data[]`` list) must hold objects, at least one of them with
    an
    ``inner`` list; returns the inner elements. One irregular object among well-formed ones (``parsed: null`` on one
    WHOIS server, ``data: null`` on one snapshot) is skipped by the trim, not a renamed element: only a non-empty list
    whose every object lacks the inner list is named."""
    bad = sorted({type(o).__name__ for o in objects if not isinstance(o, dict)})
    if bad:
        raise UnexpectedResponseError(
            "{} answered {} holding {} instead of objects".format(path, where, ", ".join(bad))
        )
    with_inner = [o for o in objects if isinstance(o.get(inner), list)]
    if objects and not with_inner:
        raise UnexpectedResponseError(
            "{} answered {} objects {} instead of objects with a '{}' list".format(
                path, where, describe_shape(objects[0]), inner
            )
        )
    return [element for o in with_inner for element in o[inner]]


def _check_graph_parsed(path: str, where: str, objects: list[Any]) -> None:
    """The documented WHOIS element is ``{field, value[]}`` (``{key, value}`` in an earlier cut of this integration's
    fixtures, still read). A server that parsed nothing (``parsed: []``) is legitimate; objects whose entries
    all have another shape are a renamed element - the change from ``key`` to ``field`` already happened once
    and a repeat must not read as "not found"."""
    entries = _check_graph_objects(path, where, objects)
    if entries and not any(isinstance(e, dict) and isinstance(e.get("field", e.get("key")), str) for e in entries):
        raise UnexpectedResponseError(
            "{} answered {}.parsed[] entries {} instead of {{field, value[]}}".format(
                path, where, describe_shape(entries[0])
            )
        )
    # The values too: the trim keeps text only, so an answer whose every value
    # became an object or a list would read as an empty record - "not found" - on a green run. One text value among
    # objects is a partial drift the trim survives and is let through.
    values = [
        v
        for e in entries
        if isinstance(e, dict)
        for v in (e.get("value") if isinstance(e.get("value"), list) else [e.get("value")])
        if v not in (None, "", [], {})
    ]
    if values and all(isinstance(v, (dict, list)) for v in values):
        raise UnexpectedResponseError(
            "{} answered {}.parsed[] values that are all objects or lists instead of text".format(path, where)
        )


# The by-id routes of the report feeds (`Get Report`, `Attach Report PDF`): `<collection>/<id>`, never `/updated`.
_REPORT_BY_ID = re.compile(
    r"^(?:apt/threat|hi/threat|apt/threat_actor|hi/threat_actor|malware/malware|hi/analytic)/[^/]+$"
)
# The by-id routes an IMC match resolves on (`Resolve IMC Matches`) that are not report feeds: the record is
# an object carrying its `id` - a string, or a list on `compromised/breached` (the thin breachedDb record).
_RESOLUTION_BY_ID = re.compile(
    r"^(?:osi/vulnerability|compromised/account_group|compromised/bank_card_group|compromised/masked_card|compromised/access|darkweb/forums|"
    r"compromised/breached|compromised/spd|osi/public_leak|osi/git_repository)/[^/]+$"
)
# The IMC public v2 routes: the incident feed is an object with an
# `incidents` list of objects (each with a string `id`) and a string `nextSyncToken`; one incident is the bare object;
# a match page is an object with a `matches` list of objects, each wrapping a `matchInfo` object whose
# `collectionItemId` is a string, and an optional string `nextPageToken`.
_IMC_UPDATED = "imc/incidents/updated"
_IMC_INCIDENT = re.compile(r"^imc/incidents/(?!updated$)[^/]+$")
_IMC_MATCHES = re.compile(r"^imc/incidents/[^/]+/matches/[^/]+$")


def _check_imc_page(path: str, body: Any) -> None:
    """The incident feed. ciaops reads a missing or non-list `incidents` as an empty page - "caught up" - so a renamed
    key must fail here. The `seqUpdate` rule's twin: a non-empty page without a
    non-empty string `nextSyncToken` would be re-delivered for ever (the walk stops, the stored token never moves)."""
    if not isinstance(body, dict) or not isinstance(body.get("incidents"), list):
        raise UnexpectedResponseError(
            "{} answered {} instead of an object with an 'incidents' list".format(path, describe_shape(body))
        )
    bad = sorted({type(item).__name__ for item in body["incidents"] if not isinstance(item, dict)})
    if bad:
        raise UnexpectedResponseError(
            "{} answered 'incidents' containing {} instead of objects".format(path, ", ".join(bad))
        )
    for item in body["incidents"]:
        if not isinstance(item.get("id"), str) or not item["id"]:
            raise UnexpectedResponseError(
                "{} answered an incident without a string 'id' ({})".format(path, describe_shape(item))
            )
    token = body.get("nextSyncToken")
    if body["incidents"] and (not isinstance(token, str) or not token):
        raise UnexpectedResponseError(
            "{} answered a non-empty page {} without a non-empty string 'nextSyncToken'".format(
                path, describe_shape(body)
            )
        )
    if token is not None and not isinstance(token, str):
        raise UnexpectedResponseError(
            "{} answered an object whose 'nextSyncToken' is {} instead of a string".format(path, type(token).__name__)
        )


def _check_imc_matches(path: str, body: Any) -> None:
    """A match page. ciaops reads a missing or non-list `matches` as an empty page - "evidence unavailable" - so a
    renamed key must fail here. `{"matches": []}` is the documented empty answer."""
    if not isinstance(body, dict) or not isinstance(body.get("matches"), list):
        raise UnexpectedResponseError(
            "{} answered {} instead of an object with a 'matches' list".format(path, describe_shape(body))
        )
    bad = sorted({type(item).__name__ for item in body["matches"] if not isinstance(item, dict)})
    if bad:
        raise UnexpectedResponseError(
            "{} answered 'matches' containing {} instead of objects".format(path, ", ".join(bad))
        )
    for item in body["matches"]:
        info = item.get("matchInfo")
        if not isinstance(info, dict):
            raise UnexpectedResponseError(
                "{} answered a match without a 'matchInfo' object ({})".format(path, describe_shape(item))
            )
        if not isinstance(info.get("collectionItemId"), str):
            raise UnexpectedResponseError(
                "{} answered a matchInfo without a string 'collectionItemId' ({})".format(path, describe_shape(info))
            )
    token = body.get("nextPageToken")
    if token is not None and not isinstance(token, str):
        raise UnexpectedResponseError(
            "{} answered an object whose 'nextPageToken' is {} instead of a string".format(path, type(token).__name__)
        )


def validate_response(endpoint: str, body: Any) -> None:
    """Raise ``UnexpectedResponseError`` when a decoded body is not the shape the endpoint documents.

    Rules are deliberately minimal - presence and type of the keys the integration reads - so a
    new key never fails validation, only a missing or re-typed one does.
    """
    path = endpoint.rstrip("/")
    if path == _IMC_UPDATED:
        _check_imc_page(path, body)
        return
    if _IMC_MATCHES.match(path):
        _check_imc_matches(path, body)
        return
    if _IMC_INCIDENT.match(path):
        if not isinstance(body, dict) or not isinstance(body.get("id"), str) or not body["id"]:
            raise UnexpectedResponseError(
                "{} answered {} instead of an object with a string 'id'".format(path, describe_shape(body))
            )
        return
    if path.endswith("/updated"):
        if not isinstance(body, dict) or not isinstance(body.get("items"), list):
            raise UnexpectedResponseError(
                "{} answered {} instead of an object with an 'items' list".format(path, describe_shape(body))
            )
        bad = [type(item).__name__ for item in body["items"] if not isinstance(item, dict)]
        if bad:
            raise UnexpectedResponseError(
                "{} answered 'items' containing {} instead of objects".format(path, sorted(set(bad)))
            )
        # Without a cursor on a non-empty page ciaops would request the next page cursor-less and
        # re-read page one forever (bounded only by the run limits) while nothing gets saved.
        if body["items"] and not isinstance(body.get("seqUpdate"), (int, str)):
            raise UnexpectedResponseError(
                "{} answered a non-empty page {} without a 'seqUpdate' cursor".format(path, describe_shape(body))
            )
        # A cursor string that is not a number cannot be saved (`int()` at the save, after the alerts were built: the
        # run failed with the server's value in the traceback). Named by type, never by value.
        cursor = body.get("seqUpdate")
        if (
            body["items"] and isinstance(cursor, str) and not (cursor.strip().isascii() and cursor.strip().isdecimal())
        ):  # ASCII digits only
            raise UnexpectedResponseError(
                "{} answered a non-numeric 'seqUpdate' cursor (a str) on a non-empty page".format(path)
            )
    elif path == "sequence_list":
        if not isinstance(body, dict) or not isinstance(body.get("list"), dict):
            raise UnexpectedResponseError(
                "sequence_list answered {} instead of an object with a 'list' object".format(describe_shape(body))
            )
    elif path == "search":
        # The documented no-hit answer is the literal null; anything else must be a list of hits, and a
        # non-empty list must hold at least one hit with a string `apiPath` - a list of hits without
        # one is not "no hits", it is an API change.
        if body is not None and not isinstance(body, list):
            raise UnexpectedResponseError("search answered {} instead of a list or null".format(describe_shape(body)))
        if body and not any(isinstance(hit, dict) and isinstance(hit.get("apiPath"), str) for hit in body):
            raise UnexpectedResponseError(
                "search answered {} with no hit carrying a string 'apiPath' (first hit: {})".format(
                    describe_shape(body), describe_shape(body[0])
                )
            )
    elif path.startswith("utils/graph/"):
        # WHOIS answers are objects. An unknown IP is an object with every WHOIS key present and empty, an
        # unknown domain a 404 - so an object with none of the keys is a renamed key (an API change), not
        # "not found": it must never be written as found: false over an earlier verdict.
        if not isinstance(body, dict):
            raise UnexpectedResponseError("{} answered {} instead of an object".format(path, describe_shape(body)))
        keys = GRAPH_KEYS.get(path.rsplit("/", 1)[-1], {})
        if keys and not any(key in body for key in keys):
            raise UnexpectedResponseError(
                "{} answered {} instead of an object with a WHOIS key (one of {})".format(
                    path, describe_shape(body), ", ".join(keys)
                )
            )
        present = [key for key in keys if key in body]
        if present and all(body[key] is None for key in present):
            # One null key beside a real one is "no data" for that key; every key null is an answer the API has
            # never given (an unknown domain is a 404, an unknown IP keeps its keys with empty values).
            raise UnexpectedResponseError(
                "{} answered an object whose every WHOIS key ({}) is null instead of a WHOIS record".format(
                    path, ", ".join(present)
                )
            )
        for key, expected in keys.items():  # a key of another type is a retyped key, not an empty answer
            if key in GRAPH_HISTORY_KEYS:
                continue  # only the history's presence counts (the every-key-null check above)
            if key in body and body[key] is not None and not isinstance(body[key], expected):
                raise UnexpectedResponseError(
                    "{} answered an object whose '{}' is {} instead of {}".format(
                        path, key, describe_shape(body[key]), _TYPE_NAMES[expected]
                    )
                )
        # The inner shape: `found` and every WHOIS field are read from the
        # summary fields and the `parsed[]` entries, so a renamed summary field or element must be named too.
        kind = path.rsplit("/", 1)[-1]
        required = GRAPH_REQUIRED_KEYS.get(kind, ())
        if required and not any(key in body for key in required):
            wanted = (
                "a WHOIS summary key ({})".format(", ".join(required))
                if kind == "ip"
                else "a '{}' key".format(required[0])
            )
            raise UnexpectedResponseError(
                "{} answered {} instead of an object with {}".format(path, describe_shape(body), wanted)
            )
        if kind == "ip":
            for key in GRAPH_SUMMARY_KEYS:
                summary = body.get(key)
                if (
                    isinstance(summary, dict)
                    and summary
                    and not any(field in summary for field in GRAPH_SUMMARY_FIELDS)
                ):
                    raise UnexpectedResponseError(
                        "{} answered a {} {} instead of one with a WHOIS summary field ({})".format(
                            path, key, describe_shape(summary), ", ".join(GRAPH_SUMMARY_FIELDS)
                        )
                    )
                # Every present summary value an object: the trim drops objects, so
                # the record would read as empty - "not found" - on a green run; a mixed answer is let through.
                if isinstance(summary, dict):
                    present = [
                        summary[field] for field in GRAPH_SUMMARY_FIELDS if summary.get(field) not in (None, "", [], {})
                    ]
                    if present and all(isinstance(v, dict) for v in present):
                        raise UnexpectedResponseError(
                            "{} answered a {} {} whose every summary value is an object instead of text".format(
                                path, key, describe_shape(summary)
                            )
                        )
            # The history is never walked: it is dropped unread, so a drift inside it cannot fail a lookup.
        elif isinstance(body.get("whois"), list):
            _check_graph_parsed(path, "whois[]", body["whois"])
    elif path == "user/granted_collections":
        if not isinstance(body, list):
            raise UnexpectedResponseError(
                "user/granted_collections answered {} instead of a list".format(describe_shape(body))
            )
    elif _REPORT_BY_ID.match(path):
        # A report by id is the bare record: an object carrying its string `id`. Checked here, before
        # ciaops's SingleRecordParser reads `.get(...)` on it - a list or null body would otherwise surface as an
        # AttributeError with a traceback instead of a named shape.
        if not isinstance(body, dict) or not isinstance(body.get("id"), str):
            raise UnexpectedResponseError(
                "{} answered {} instead of an object with a string 'id'".format(path, describe_shape(body))
            )
    elif _RESOLUTION_BY_ID.match(path):
        # A resolved IMC match: the bare TI record with its `id` - a string, or a non-empty list on
        # compromised/breached. Checked before ciaops's SingleRecordParser reads `.get(...)` on it.
        has_id = isinstance(body, dict) and (
            (isinstance(body.get("id"), str) and body["id"]) or (isinstance(body.get("id"), list) and body["id"])
        )
        if not has_id:
            raise UnexpectedResponseError(
                "{} answered {} instead of an object with an 'id' (a string, or a list on compromised/breached)".format(
                    path, describe_shape(body)
                )
            )


def schema_drift(expected: frozenset[str], record: Any) -> tuple[list[str], list[str]]:
    """``(new_keys, missing_keys)`` of a record's top level against the documented key set."""
    if not isinstance(record, dict) or not expected:
        return [], []
    keys = set(record)
    return sorted(keys - expected), sorted(expected - keys)
