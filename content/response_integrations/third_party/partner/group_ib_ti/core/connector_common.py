"""Pieces shared by the connectors.

Connector scripts cannot import each other: in the SOAR IDE each connector is a standalone
script and only the integration's Managers (this ``core`` package) are importable. Anything two
connectors share lives here.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable

from ciaops.collections_meta import TICollections
from ciaops.exception import ConnectionException, DegenerateCursorError, InputException, NotFoundException
from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution

from .adapter import PlaybookAdapter
from .errors import IntegrationError, ParameterError, UnexpectedResponseError, classify, safe_failure_text

# Fraction of PythonProcessTimeout after which no further portion is requested, leaving the rest
# for masking, packaging and the platform round-trip.
TIME_BUDGET_FRACTION = 0.6


START_CURSOR_COMPUTED = (
    "sequence_list answered no dated cursor for {} at {}; the start cursor was computed for that "
    "day by the client library"
)


# -- how a connector run ends -----------------------------------------------------------------------------------------

POSITION_SAVED_TAIL = " The stored position had already moved, so this run's records are not read again."
TEST_RUN_POSITION = "Test run: the stored position is not moved; the next scheduled run reads these records again."
POSITION_NOT_STORED = (
    "The feed position could not be stored (the platform refused the write): this run's alerts are not delivered and "
    "the next run reads the same records again. If it repeats, check the platform."
)
START_404 = (
    "Group-IB API answered HTTP 404 for the first request of the run: the API URL is wrong or a proxy strips its "
    "path. Check the API URL (it must end with /api/v2/)."
)


def int_param(siemplify: Any, name: str, default: int, *, print_value: bool = True) -> int:
    """A whole-number connector parameter. A value the platform cannot read as a number is named by its parameter
    (the SDK's own error names neither in a form fit for the log)."""
    try:
        return siemplify.extract_connector_param(
            param_name=name, default_value=default, input_type=int, print_value=print_value
        )
    except Exception:  # noqa: BLE001 - the SDK raises a bare Exception / ValueError here
        raise ParameterError("{} must be a whole number".format(name)) from None


def required_param(siemplify: Any, name: str) -> str:
    """A mandatory connector parameter; when it is missing the run says which one."""
    try:
        return siemplify.extract_connector_param(param_name=name, is_mandatory=True, print_value=True)
    except Exception:  # noqa: BLE001 - the SDK raises a bare Exception for a missing mandatory parameter
        raise ParameterError("{} is required and has no value".format(name)) from None


def start_failure(exc: BaseException) -> IntegrationError | None:
    """The failure of a run's first request as the connector reports it: classified, a 404 named for what it is on a
    route that always exists (the API URL), or ``None`` for anything the caller should let through as it is."""
    if isinstance(exc, NotFoundException):
        return IntegrationError(START_404, status=404, cause=exc)
    return classify(exc)


def run_connector(script_name: str, body: Callable[[Any], tuple[list[Any], Callable[[], None]]]) -> None:
    """Run a connector's ``body`` and end the script the way the platform can show.

    ``body(siemplify)`` reads the feed and returns the alerts and a ``commit`` that stores the feed position. The
    position is stored first and the alerts are returned after it, as before.

    A failure is written as one ERROR row, ``<class>: <text>`` (``safe_failure_text``: a text the integration or its
    client library worded, or the operator's own parameter - never an unclassified exception's). A scheduled run
    then returns an empty package: the platform takes a script's
    log rows only from the package, so a run that ends on an exception leaves the connector's log without the reason.
    A Test run raises instead - the Test dialog shows the failure itself - and never stores a position: what a Test
    run shows is not ingested, and a position moved by it would make the next scheduled run skip those records.

    Once the package is being written nothing more can be reported through it: a failure there leaves the script as
    an exception, its row saying that the position had moved."""
    siemplify = SiemplifyConnectorExecution()
    siemplify.script_name = script_name
    test_run = bool(siemplify.is_test_run)
    saved = delivering = False
    try:
        alerts, commit = body(siemplify)
        # The package is JSON written with this default: a value it cannot write is found here, while the position
        # can still stay where it is.
        json.dumps(alerts, default=lambda o: o.__dict__)
        if test_run:
            siemplify.LOGGER.info(TEST_RUN_POSITION)
        else:
            try:
                commit()
            except IntegrationError:
                raise
            except Exception:  # noqa: BLE001 - the store's own text never reaches the log
                raise IntegrationError(POSITION_NOT_STORED) from None
            saved = True
        delivering = True
        siemplify.return_package(alerts)
    except Exception as exc:
        siemplify.LOGGER.error(
            "{}: {}{}".format(type(exc).__name__, safe_failure_text(exc), POSITION_SAVED_TAIL if saved else "")
        )
        if test_run or delivering:
            raise
        siemplify.return_package([])


def _refuse_backfill(collection: str, start_date: str, answer: Any) -> ParameterError:
    return ParameterError(
        "sequence_list returned no dated cursor for {} at {} (got {!r}); refusing to start a "
        "full backfill. Check the Start date (YYYY-MM-DD, not in the future) and that the "
        "collection is granted to the account.".format(collection, start_date, answer)
    )


# Fixed texts; the date is the operator's own parameter value.
START_DATE_IN_THE_FUTURE = (
    "Start date {} is in the future (today is {} UTC): the connector would run without finding a record until that "
    "day. "
    "Set a Start date of today or earlier (YYYY-MM-DD). No request was sent."
)
# `sequence_list` answered (the key works) without a dated cursor, and the feed refused the one-record request
# that checks a computed cursor - the collection is not granted. Never the credentials message.
START_NOT_GRANTED = (
    "sequence_list returned no dated cursor for {} at {}, and the feed refused the request that checks a computed one "
    "(HTTP 403). Check that the collection is granted to the account. No feed page was requested."
)


# Collections the library has a cursor unit for (``TICollections.DATE_CURSOR_SCALE``) whose records carry no
# ``seqUpdate`` - its read-back can never confirm a computed cursor there, so a first run without a dated cursor is
# still refused (``compromised/breacheddb``; pinned by a test that runs ``dated_cursor``).
COMPUTED_START_UNCONFIRMABLE: frozenset[str] = frozenset({"compromised/breacheddb"})


def computed_start_possible(collection: str) -> bool:
    """Whether a first run of ``collection`` can start from the library's computed cursor when ``sequence_list`` has no
    dated one. What the README and the release note list is derived from this
    (tests/test_core/test_packaging.py)."""
    return collection in TICollections.DATE_CURSOR_SCALE and collection not in COMPUTED_START_UNCONFIRMABLE


def _today_utc() -> date:
    return datetime.now(timezone.utc).date()


# East of UTC an operator's local "today" is tomorrow in UTC for some hours (UTC+14 at most), so one
# day ahead is let through; the server answers a dated cursor for it like for any day.
START_DATE_SLACK_DAYS = 1


def _refuse_future(start_date: str) -> None:
    """A Start date more than ``START_DATE_SLACK_DAYS`` after today (UTC) is refused before any request. A value
    that does not parse as YYYY-MM-DD is left to the library, which names the format."""
    try:
        day = datetime.strptime(start_date, "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return
    today = _today_utc()
    if day > today + timedelta(days=START_DATE_SLACK_DAYS):
        raise ParameterError(START_DATE_IN_THE_FUTURE.format(start_date, today.isoformat()))


def _numeric_or_absent(value: Any, collection: str) -> None:
    """A ``sequence_list`` value is ASCII decimal digits or absent; anything else is a wrong
    shape, named by type and never by value. The library reads every answer that is not a dated cursor as "none" - a
    wrong-typed one must stop the run here, not be replaced by a computed cursor."""
    if value in (None, ""):
        return
    if isinstance(value, bool) or not (
        isinstance(value, int) or (isinstance(value, str) and value.isascii() and value.isdecimal())
    ):
        raise UnexpectedResponseError(
            "sequence_list answered a {} cursor for {} instead of a number; the run stops before any feed "
            "request.".format(type(value).__name__, collection)
        )


def dated_cursor(siemplify: Any, poller: Any, collection: str, start_date: str | None) -> int:
    """The cursor a first run of ``collection`` starts from for ``start_date`` (default: one day back); never 0 or 1.

    The library picks it (``TIPoller.start_cursor``). It asks
    ``sequence_list`` (again while the answer is 0, 1 or nothing); where the server has no dated cursor and the
    collection's cursor unit is known, it computes the cursor of the day's start (midnight UTC less three hours) and
    reads one record back to confirm the unit. Where the unit is unknown, or the records do not confirm the computed
    value, the run is refused: a walk from 0 or 1 is a full backfill (and never ends on ``ioc/primary``)."""
    if not start_date:
        start_date = PlaybookAdapter.get_default_date(days=1)
    _refuse_future(start_date)
    siemplify.LOGGER.info("First run: resolving a cursor for {} from {}".format(collection, start_date))
    try:
        position = poller.start_cursor(collection, start_date, on_degenerate="raise")
    except DegenerateCursorError as exc:
        _numeric_or_absent(exc.answer, collection)
        raise _refuse_backfill(collection, start_date, exc.answer) from None
    except InputException as exc:  # the library names the date format it takes
        raise ParameterError("Start date: {}".format(exc)) from None
    except ConnectionException as exc:
        # A 403 on the library's read-back (`<collection>/updated`, after `sequence_list` answered with this
        # key) is the collection's grant. Every other failure, and a 403 on `sequence_list` itself, propagates as it is.
        if getattr(exc, "status_code", None) == 403 and str(getattr(exc, "path", "") or "").rstrip("/").endswith(
            "{}/updated".format(collection)
        ):
            error = IntegrationError(START_NOT_GRANTED.format(collection, start_date), status=403)
            error.names_grant = True  # the text is complete - a connector adds no grant tail of its own
            raise error from None
        raise
    cursor, answer = position.sequpdate, position.answer
    _numeric_or_absent(answer, collection)
    _numeric_or_absent(cursor, collection)
    if cursor in (None, 0, 1, "0", "1", ""):
        raise _refuse_backfill(collection, start_date, answer)
    if position.source != "sequence_list":
        siemplify.LOGGER.info(START_CURSOR_COMPUTED.format(collection, start_date))
    return int(cursor)


CONTEXT_STORE_READ = (
    "The platform's connector context store could not be read (key {}): the run stops before any request, so the "
    "stored "
    "checkpoint is neither lost nor moved forward. Re-run; if it repeats, check the platform."
)


def _ctx_get(siemplify: Any, identifier: str, key: str) -> Any:
    """A connector context property, JSON-decoded when the store holds the SDK's encoded form; None when absent.

    The SDK answers a missing row with None (or an empty string); it raises only when the store itself failed. That
    failure must not read as "no checkpoint": a first run would start at now minus the window and could skip every
    incident between the stored position and then. Fixed text, the cause not quoted."""
    try:
        value = siemplify.get_connector_context_property(identifier, key)
    except Exception:  # noqa: BLE001 - any store failure stops the run with its reason logged
        raise IntegrationError(CONTEXT_STORE_READ.format(key)) from None
    if value in (None, "", "null"):
        return None
    if isinstance(value, str) and value[:1] in ('"', "[", "{") or (isinstance(value, str) and value.isdigit()):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def _ctx_set(siemplify: Any, identifier: str, key: str, value: Any) -> None:
    """Store ``value`` JSON-encoded: the platform keeps context properties as strings, and the encoding keeps a token
    a token and a counter a number when ``_ctx_get`` reads them back."""
    siemplify.set_connector_context_property(identifier, key, json.dumps(value))


# -- the stored feed position and the feed-selection guard ------------------

CTX_FEED_FINGERPRINT = "ti_feed_fingerprint"
CTX_BOUNDARY_IDS = "ti_boundary_ids"
# The TI Collection Connector's selection (collection, hunting view, applied filters) in clear, beside its
# fingerprint, so a filter change that only narrows can resume. Trusted only while it hashes to the stored fingerprint.
CTX_FEED_SELECTION = "ti_feed_selection"
# After a Collection / Apply hunting rules change the first run starts at `Start date` only when it is this recent:
# a date set at the instance's creation months ago would otherwise backfill months.
CHANGE_START_MAX_DAYS = 30
FEED_CHANGED = (
    "Connector feed selection changed (Collection / Apply hunting rules / a collection filter): this run starts as a "
    "first run from {}"
)
IOC_TYPE_CHANGED = (
    "IoC type changed: resuming from the stored feed position; no backfill - earlier records of the new type are not "
    "read (create a new instance for a backfill)"
)


def feed_fingerprint(selection: dict[str, Any]) -> str:
    """sha256 of the canonical JSON of what selects a connector's feed."""
    return hashlib.sha256(json.dumps(selection, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def fetch_cursor(siemplify: Any) -> int | None:
    """The stored ``seqUpdate``, ``None`` when there is none. A store failure stops the run before any request: the SDK
    raises a generic ``Exception`` carrying the database's own text, which never reaches a message."""
    try:
        stored = siemplify.fetch_timestamp(datetime_format=False, timezone=False)
    except Exception:  # noqa: BLE001 - any store failure stops the run with its reason logged
        raise IntegrationError(CONTEXT_STORE_READ.format("timestamp")) from None
    return int(stored) if stored else None


@dataclass(slots=True)
class FeedStart:
    """Where a run starts: the cursor, the ids already delivered at it (tie-safe resume) and which kind of
    start applied: ``first`` (no stored cursor), ``adopt`` (a cursor without fingerprint - a position stored by
    an earlier build), ``resume`` (same selection), ``changed`` (a new selection: first run) or ``changed_resume``
    (a new selection that resumes the stored position - the IoC connector's ``IoC type``; the collection connector's
    narrowed filters)."""

    cursor: int
    row: str
    boundary_ids: list[str] = field(default_factory=list)


def _change_start_date(start_date: str | None) -> str:
    default = PlaybookAdapter.get_default_date(days=1)
    if not start_date:
        return default
    try:
        parsed = datetime.strptime(start_date, "%Y-%m-%d")
    except ValueError:
        return start_date  # dated_cursor names the bad date
    return start_date if parsed >= datetime.now() - timedelta(days=CHANGE_START_MAX_DAYS) else default


def start_feed(
    siemplify: Any,
    poller: Any,
    collection: str,
    start_date: str | None,
    fingerprint: str,
    *,
    on_change: str = "first_run",
    narrowed: Callable[[Any, Any], str | None] | None = None,
) -> FeedStart:
    """Read the stored position and selection (every store read before any request), then decide how the run starts.

    ``narrowed(stored_selection, stored_fingerprint)`` (the collection connector): on a changed fingerprint,
    the INFO line of a filter change that only narrows - the stored position is then resumed - or ``None`` (restart)."""
    identifier = siemplify.context.connector_info.identifier
    stored = fetch_cursor(siemplify)
    stored_fingerprint = _ctx_get(siemplify, identifier, CTX_FEED_FINGERPRINT)
    ids = _ctx_get(siemplify, identifier, CTX_BOUNDARY_IDS)
    ids = [str(i) for i in ids if i is not None] if isinstance(ids, list) else []
    stored_selection = _ctx_get(siemplify, identifier, CTX_FEED_SELECTION) if narrowed is not None else None
    if stored is None:
        return FeedStart(dated_cursor(siemplify, poller, collection, start_date), "first")
    if stored_fingerprint is None:
        return FeedStart(stored, "adopt", ids)
    if stored_fingerprint == fingerprint:
        return FeedStart(stored, "resume", ids)
    if on_change == "resume":
        siemplify.LOGGER.info(IOC_TYPE_CHANGED)
        return FeedStart(stored, "changed_resume", ids)
    line = narrowed(stored_selection, stored_fingerprint) if narrowed is not None else None
    if line:
        siemplify.LOGGER.info(line)
        return FeedStart(stored, "changed_resume", ids)
    date = _change_start_date(start_date)
    siemplify.LOGGER.info(FEED_CHANGED.format(date))
    return FeedStart(dated_cursor(siemplify, poller, collection, date), "changed")


CONTEXT_STORE_WRITE = (
    "The platform's connector context store could not be written (key {}): this run's alerts are still delivered; {}"
)
# What the next run does after each failed write (see save_feed_state's docstring).
CONTEXT_STORE_WRITE_CONSEQUENCE = {
    CTX_BOUNDARY_IDS: (
        "the next run may re-read records at the saved position, or skip the rest of a group of records sharing the "
        "saved position if this run stopped inside one."
    ),
    CTX_FEED_FINGERPRINT: (
        "after a change of Collection, Apply hunting rules, a collection filter or IoC type the next run may repeat "
        "its "
        "start (duplicates, not loss) until a write succeeds."
    ),
    CTX_FEED_SELECTION: (
        "a later filter change is then treated as a restart from Start date (duplicates, not loss) until a write "
        "succeeds."
    ),
    # The IMC connector's filter fingerprint (core/imc.py; the key literal: imc imports this module, not the reverse).
    "imc_filter_fingerprint": (
        "after a change of Statuses, Collections or Minimum scoring the next run may repeat its first-run re-sync "
        "(incidents upsert on their id, nothing is skipped) until a write succeeds."
    ),
}


def _ctx_set_after_cursor(siemplify: Any, identifier: str, key: str, value: Any) -> None:
    """A write that follows the saved cursor. Its failure must not abort the run: the cursor already moved, so an abort
    before ``return_package`` would drop this run's records for good. Logged with a fixed
    text - the store's own exception text never reaches the log or run history."""
    try:
        _ctx_set(siemplify, identifier, key, value)
    except Exception:  # noqa: BLE001 - any store failure: log, deliver the alerts anyway
        consequence = CONTEXT_STORE_WRITE_CONSEQUENCE.get(
            key, "the next run may re-read some records at the saved position."
        )
        siemplify.LOGGER.error(CONTEXT_STORE_WRITE.format(key, consequence))


def save_feed_state(
    siemplify: Any,
    start: FeedStart,
    last_cursor: Any,
    boundary_ids: list[str],
    fingerprint: str,
    selection: dict[str, Any] | None = None,
) -> None:
    """Write order: the cursor, the ids at it, then the fingerprint; with ``selection`` the
    selection just before the fingerprint - read back only while the two agree. A failure of the cursor save stops the
    run
    (nothing moved: the next run re-reads). A failure of either later write is logged and the run still delivers its
    alerts. This run's records are never skipped; what the next run does:
    - a failed ids write: with ids of an earlier position stored, they are ignored (a record counts as re-delivered only
      at the position its id was seen at) - duplicates at worst. With **no** ids stored (a first run, a
      ``compromised/breacheddb`` run, a group over ``TIE_SEEN_LIMIT``) the next run resumes exclusively: if this run
      stopped (Max records, the deadline) inside a group of records sharing the saved position, the rest of that group
      can be skipped - the one case of loss.
    - a failed fingerprint write: with no fingerprint stored (a first run) the next run adopts the saved cursor; on a
      ``changed`` start the *stale* old fingerprint stays, so every following run repeats the Start-date backfill until
      a
      write succeeds - duplicates, not loss.
    Without a saved cursor the fingerprint is still written when the stored cursor already belongs to this selection
    (adopt, resume), never after a first run."""
    identifier = siemplify.context.connector_info.identifier
    if last_cursor is not None:
        siemplify.save_timestamp(datetime_format=False, timezone=False, new_timestamp=int(last_cursor))
        siemplify.LOGGER.info("Saved seqUpdate {}".format(last_cursor))
        _ctx_set_after_cursor(siemplify, identifier, CTX_BOUNDARY_IDS, [str(i) for i in boundary_ids])
        if selection is not None:
            _ctx_set_after_cursor(siemplify, identifier, CTX_FEED_SELECTION, selection)
        _ctx_set_after_cursor(siemplify, identifier, CTX_FEED_FINGERPRINT, fingerprint)
    elif start.row in ("adopt", "resume", "changed_resume"):
        if selection is not None:
            _ctx_set_after_cursor(siemplify, identifier, CTX_FEED_SELECTION, selection)
        _ctx_set_after_cursor(siemplify, identifier, CTX_FEED_FINGERPRINT, fingerprint)
