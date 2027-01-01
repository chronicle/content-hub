"""``Get Report`` and ``Attach Report PDF``.

One report by id from a report feed - ``apt/threat``, ``hi/threat``, ``apt/threat_actor``, ``hi/threat_actor``,
``malware/malware``, ``hi/analytic`` - and, for the three that have one, its PDF as a case attachment.

API facts: ``GET <collection>/<id>`` answers the bare
record with the same keys as the ``/updated`` item (apt/hi threats carry ``title``, actors and malware ``name``;
``portalLink`` is absent, or present and empty on ``malware/malware``); an unknown id is ``404 {"code":404,
"message":"Not Found"}`` → ciaops ``NotFoundException``. ``download_threat_pdf(id)`` = ``GET common/threat/<id>/pdf``
for apt and hi ids alike (``application/pdf``); ``download_analytic_report_pdf(file.name)`` = ``GET
hi/analytic/<id>/file/<hash>`` answers ``application/octet-stream`` (it can be over 20 MB) whose body starts ``%PDF-``
and
whose sha256 equals the record's ``file.hash``; neither sends ``Content-Length``.

Rules shared with the other actions: a 404 on the record read is "no such report" only on a proven API URL - the
first 404 of the run is checked with one ``user/granted_collections`` probe (its own 404 is the API URL; a list
without the collection is the grant). ``Attach Report PDF`` reads the record first for every collection, so a 404 on
the PDF route after a found record is "no PDF for this report", a distinct outcome. A
401/403 is the credentials (a 403 also names the collection's grant); 429 / 5xx / timeout / TLS
end the run FAILED; a body of the wrong shape is named by type and key names (``core/errors.py``); the record is
masked (``core/masking.py``) and its lists bounded before it reaches the result; the result is size-guarded like
the enrichment actions'; the PDF body never reaches a log line or a message - only its size and sha256 do.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import traceback
from typing import Any

from ciaops.exception import EmptyRecordError, InputException, NotFoundException
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import Attachment

from .case_feeds import REPORT_COLLECTIONS, bound_lists
from .config import Config
from .enrichment import RESULT_SIZE_SHARE, _int_param
from .errors import IntegrationError, UnexpectedResponseError, classify, describe_shape
from .masking import MASK_DEFAULT, PARAM_MASK, maybe_mask
from .utils_manager import GIBConnector

PDF_COLLECTIONS = ("apt/threat", "hi/threat", "hi/analytic")  # actors and malware families have no PDF
ANALYTIC = "hi/analytic"

# "Report collection", not "Collection": the collection-dropdown actions are retired and a test pins
# that no action offers a `Collection` parameter again; this one is a free-text name checked in code, like the
# search actions' `Collections`.
PARAM_COLLECTION = "Report collection"
PARAM_REPORT_ID = "Report ID"
PARAM_MAX_PDF_MB = "Max PDF Size MB"
# The PDF is added to the case with the platform's case-attachment call, which takes 5 MB at most. (A result
# attachment - `siemplify.result.add_attachment` - is stored as base64 inside the action's result JSON: the case wall
# offers it as a JSON download, never as a file.)
MAX_PDF_MB_DEFAULT = 5
MAX_PDF_MB_CAP = 5
# The parameter still accepts the earlier range (1-50, default 20): a playbook step keeps the value it was saved with,
# and refusing it would fail every such step. A value above the platform's limit is read as that limit, with a note.
MAX_PDF_MB_ACCEPTED = 50
CAP_LOWERED_NOTE = "Max PDF Size MB {} is above what the platform takes as a case attachment: {} used"

PDF_MAGIC = b"%PDF-"
ATTACH_REFUSED = "The platform did not accept the PDF of {} {} as a case attachment ({}). Nothing attached."
ATTACH_REFUSED_SIZE = (
    "The platform did not accept the PDF of {} {} as a case attachment: the file ({:.1f} MB) is over the platform's "
    "attachment size "
    "limit. Nothing attached; fetch the report from the portal."
)
# A multi-MB download has been seen to die mid-body with "TLS/SSL connection has been closed (EOF)" and succeed on
# retry; ciaops retries body-read errors only for ContentDecodingError, and the shared
# classifier reads any SSL text as a certificate problem. The two downloads are retried once on a transport failure,
# and a second EOF is named as the connection closing - never as a certificate.
_CLOSED_MARKERS = (
    "EOF",
    "Connection broken",
    "connection has been closed",
    "ConnectionResetError",
    "RemoteDisconnected",
)
DOWNLOAD_CLOSED = (
    "The connection closed during the download of {} {} twice (an EOF or a broken connection while the body was read - "
    "the SDK's "
    "retries do not cover a body read): nothing attached, re-run."
)
# The result schemas. `found` is false for an unknown id (a COMPLETED run: a wrong id is an answer).
REPORT_KEYS = frozenset({"collection", "id", "found", "title", "dates", "portal_link", "report", "notes"})
ATTACH_KEYS = frozenset({"collection", "id", "found", "attached", "size_bytes", "sha256", "filename", "notes"})
# Report dates, as the feeds name them (apt/hi threats carry all five; analytic reports `datePublished`;
# actors and malware the record stamps).
DATE_KEYS = (
    ("published", "datePublished"),
    ("first_seen", "dateFirstSeen"),
    ("last_seen", "dateLastSeen"),
    ("created", "createdAt"),
    ("updated", "updatedAt"),
)

NOT_FOUND_NOTE = "no such report (HTTP 404)"
# The record exists (read first) but common/threat/<id>/pdf answers 404: a report without a PDF, or one whose PDF is
# not generated yet - not "no such report".
NO_PDF_NOTE = "no PDF for this report (HTTP 404)"
OMITTED_NOTE = "report body omitted: the result would exceed the platform's JSON size limit"
UNVERIFIED_NOTE = "file.hash absent or not a string: integrity not verified"
LOOKUP_404 = (
    "Group-IB API answered HTTP 404 for a lookup route: the API URL is wrong or a proxy strips its path. "
    "Check the API URL (it must end with /api/v2/)."
)
# A report id goes into a URL path: one identifier, nothing that could become a second segment or a query.
_REPORT_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_RESERVED_SEGMENTS = frozenset({"updated"})
# The record on the same collection has just answered 200, so the key and the collection grant are proven: a 403 on
# the PDF route is the PDF entitlement, and the credentials wording would send the operator the wrong way.
# A 401 is never an entitlement and keeps the shared wording.
PDF_FORBIDDEN = (
    "Group-IB API answered HTTP 403 for {route}: the {collection} record {report_id} was readable, so the API key and "
    "the "
    "collection grant are fine - the account lacks the entitlement for the report PDF itself. Nothing attached; check "
    "the "
    "PDF ({entitlement}) entitlement with Group-IB."
)
# The entitlement named is the route's own: threat PDFs come from common/threat, analyst PDFs from the hi/analytic file
# route.
_PDF_ENTITLEMENT = {ANALYTIC: "hi/analytic file"}


class PdfForbidden(IntegrationError):
    """A 403 on a PDF route after the record was read: already a complete message, not to be re-worded."""


def collection_param(raw: Any, allowed: tuple[str, ...]) -> str:
    text = str(raw or "").strip().lower()
    if text not in allowed:
        raise ValueError(f"{PARAM_COLLECTION} must be one of {', '.join(allowed)}; got {raw!r}.")
    return text


def report_id_param(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        raise ValueError(f"{PARAM_REPORT_ID} is required.")
    # A value made only of dots passes the character class but is a path segment the URL resolves away (ciaops refuses
    # `.` and `..` with InputException, which nothing downstream classifies).
    if not _REPORT_ID.match(text) or set(text) == {"."}:
        raise ValueError(
            f"{PARAM_REPORT_ID} must be a single identifier of up to 128 characters (no quotes, slashes or spaces; not "
            f"a dot segment)."
        )
    # `<collection>/updated` is the feed route: it answers a page envelope that the /updated shape rule accepts, and
    # the parser would read it as a found report with a hundred records.
    if text.lower() in _RESERVED_SEGMENTS:
        raise ValueError(f"{PARAM_REPORT_ID} must be a report id, not a reserved path segment ({text.lower()}).")
    return text


def not_granted_message(collection: str, report_id: str) -> str:
    return (
        f"Group-IB API answered HTTP 404 for {collection}/{report_id} and {collection} is not among this account's "
        f"granted entries "
        "(user/granted_collections): the collection is not granted to this account, or not exposed at this API URL - "
        "Ping's result "
        "lists the granted entries. Check the grant and the API URL (it must end with /api/v2/)."
    )


def _granted(granted: Any, collection: str) -> bool:
    return isinstance(granted, list) and any(isinstance(g, dict) and g.get("collection") == collection for g in granted)


# Fixed text, no id and no server text.
EMPTY_RECORD = (
    '{}: the record route answered without a body (HTTP {}), which is not "no such report"; nothing was '
    "read. Run the action again."
)


def _trust_404(poller: Any, collection: str, report_id: str, state: dict[str, bool]) -> None:
    """A 404 is "no such report" only on a proven API URL: the first 404 of the run is checked with one probe of
    ``user/granted_collections`` - its own 404 propagates as the lookup-404 failure (API URL), a list without the
    collection is the grant. After that (or after any 2xx) 404s are trusted."""
    if state.get("proven"):
        return
    granted = poller.send_request(endpoint="user/granted_collections")  # a 404 here is the API URL: propagates
    if not _granted(granted, collection):
        raise IntegrationError(not_granted_message(collection, report_id), status=404)
    state["proven"] = True


def fetch_report(poller: Any, collection: str, report_id: str, state: dict[str, bool]) -> dict[str, Any] | None:
    """The bare record of ``<collection>/<id>`` (``search_feed_by_id`` → ``raw_dict``; the shape is checked by
    ``validate_response`` before the parser sees it), or ``None`` for a trusted 404."""
    try:
        record = poller.search_feed_by_id(collection, report_id).raw_dict
    except EmptyRecordError as exc:
        # ciaops 3.4.0 raises this NotFoundException subclass for a 204 or a 200 without a body. That
        # is a server answer that could not be read, not "no such report": a visible failure.
        raise UnexpectedResponseError(
            EMPTY_RECORD.format(collection, getattr(exc, "status_code", None) or 200)
        ) from None
    except NotFoundException:
        _trust_404(poller, collection, report_id, state)
        return None
    state["proven"] = True
    return record


def trim_report(record: dict[str, Any], collection: str, *, mask: bool) -> dict[str, Any]:
    """The record as the result carries it: masked only when the switch is on, lists bounded. No string cap:
    report bodies run past 65,536 chars (malware/malware 148,582) and earlier versions delivered them whole -
    the result-size guard in the action body is the only bound. The input is left as it is."""
    return bound_lists(maybe_mask(copy.deepcopy(record), collection, mask))


def title_of(record: dict[str, Any]) -> str | None:
    for key in ("title", "name"):  # reports carry `title`, actor profiles and malware families `name`
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def dates_of(record: dict[str, Any]) -> dict[str, str]:
    return {label: record[key] for label, key in DATE_KEYS if isinstance(record.get(key), str) and record[key]}


def portal_link_of(record: dict[str, Any]) -> str | None:
    """The record's own ``portalLink`` when it has one. The report feeds carry none (or an empty one), and a
    portal URL is never constructed - so the result says null rather than inventing one."""
    link = record.get("portalLink")
    return link if isinstance(link, str) and link else None


def file_pointer(collection: str, report_id: str, record: dict[str, Any]) -> tuple[str, str | None, str | None]:
    """An hi/analytic record's ``file.name`` (the download argument), ``file.hash`` (the sha256 the download must
    match) and, when the hash is absent or not a string, the note that says the download goes unverified. A record
    without a string ``file.name``, or one whose name is not a path of plain segments (``/<id>/file/<hash>``: no
    empty path, no ``.`` / ``..`` segment - ciaops refuses those with InputException), is a wrong shape."""
    file = record.get("file")
    if not isinstance(file, dict) or not isinstance(file.get("name"), str) or not file["name"]:
        raise UnexpectedResponseError(
            "{}/{} answered a record whose 'file' is {} instead of an object with a string 'name'".format(
                collection, report_id, describe_shape(file)
            )
        )
    segments = [segment for segment in file["name"].split("/") if segment]
    if not segments or any(segment in (".", "..") for segment in segments):
        raise UnexpectedResponseError(
            "{}/{} answered a record whose 'file.name' is not a path of plain segments (expected /<id>/file/<hash>; "
            "got {} segment(s), "
            "a dot segment among them)".format(collection, report_id, len(segments))
        )
    expected = file.get("hash")
    if isinstance(expected, str) and expected:
        return file["name"], expected, None
    return file["name"], None, "{} (file.hash is {})".format(UNVERIFIED_NOTE, describe_shape(expected))


def _sdk_size(part: Any) -> int:
    # The SDK stores each JSON as a string and measures json.dumps of the whole: every quote and backslash is
    # escaped twice. Measure the same way (see enrichment.trim_if_oversized).
    return len(json.dumps(json.dumps(part)))


def post_case_attachment(siemplify: Any, payload: dict[str, Any]) -> None:
    """Add one file to the case: a POST to the platform's AddAttachment address, as the SDK's own `add_attachment` sends
    it - but a refusal raises. (The SDK's method logs a refused upload and carries on, so an action using it would say
    "attached" with nothing on the case.)"""
    response = siemplify.session.post(siemplify.address_provider.provide_add_attachment_address(), json=payload)
    siemplify.validate_siemplify_error(response)


def case_attachment(siemplify: Any, report_id: str, description: str, data: bytes) -> dict[str, Any]:
    """The platform's attachment record for one PDF, with the SDK's own field names."""
    blob = base64.b64encode(data).decode("ascii")
    attachment = Attachment(
        getattr(siemplify, "case_id", None),
        getattr(siemplify, "alert_id", None),
        blob,
        ".pdf",
        report_id,
        description,
        False,
        len(data),
        len(blob),
    )
    return dict(attachment.__dict__)


def _refusal_class(exc: Exception) -> str:
    """What a refused attachment is called in the run's message: the HTTP status when the platform gave one, else the
    exception's class. The platform's own text is never repeated."""
    match = re.match(r"\s*(\d{3})\b", str(exc))
    return f"HTTP {match.group(1)}" if match else type(exc).__name__


def _download(siemplify: Any, collection: str, report_id: str, route: str, download: Any, *args: Any) -> bytes:
    """One download, retried once on a transport failure (TLS or connection); a second EOF / broken connection is
    named as the connection closing. A 403 after the record was read is the PDF entitlement (``PdfForbidden``).
    A 404 and anything else that is not a transport failure propagate as they are."""

    def forbidden(exc: Exception, failure: Any) -> None:
        # Both attempts share the rule: a 403 on the PDF route after the record was read is the PDF entitlement
        # (the retry path too).
        if failure is not None and failure.status == 403:
            raise PdfForbidden(
                PDF_FORBIDDEN.format(
                    route=route,
                    collection=collection,
                    report_id=report_id,
                    entitlement=_PDF_ENTITLEMENT.get(collection, "common/threat"),
                ),
                status=403,
            ) from exc

    try:
        return download(*args)
    except NotFoundException:
        raise
    except Exception as exc:  # noqa: BLE001 - only a classified transport failure is retried
        failure = classify(exc)
        forbidden(exc, failure)
        if failure is None or failure.transport not in ("tls", "connect"):
            raise
        siemplify.LOGGER.warn(
            "Attach Report PDF: {} {} - the download failed on the transport ({}); retrying once".format(
                collection, report_id, failure.transport
            )
        )
        try:
            return download(*args)
        except NotFoundException:
            raise
        except Exception as again:  # noqa: BLE001
            second = classify(again)
            forbidden(again, second)
            if (
                second is not None
                and second.transport in ("tls", "connect")
                and any(marker in str(again) for marker in _CLOSED_MARKERS)
            ):
                raise IntegrationError(
                    DOWNLOAD_CLOSED.format(collection, report_id), cause=again, transport=second.transport
                ) from again
            raise


def _insight_content(
    collection: str, report_id: str, title: str | None, dates: dict[str, str], link: str | None
) -> str:
    parts = [f"Group-IB TI {collection} report {report_id}" + (f": {title}." if title else ".")]
    if dates:
        parts.append("; ".join(f"{label.replace('_', ' ')} {value}" for label, value in dates.items()) + ".")
    if link:
        parts.append(f"Portal: {link}")
    return " ".join(parts)


def _failure_message(exc: Exception, collection: str) -> str | None:
    if isinstance(exc, PdfForbidden):
        return str(exc)  # already names the route and the entitlement; the grant sentence would be wrong here
    failure = classify(exc)
    if failure is None:
        return None
    message = failure.action_message
    if failure.status == 403:
        # The report feeds are licensed separately; nothing earlier in the run proved the key.
        message += f" Or {collection} is not granted to this account - Ping's result lists the granted entries."
    return message


def run_get_report() -> None:
    """Body of ``Get Report``: parameters, one GET by id, the trimmed record, a case insight, the result."""

    siemplify = SiemplifyAction()
    siemplify.script_name = Config.GC_GET_REPORT_SCRIPT_NAME
    out: dict[str, Any] = {
        "collection": None,
        "id": None,
        "found": False,
        "title": None,
        "dates": {},
        "portal_link": None,
        "report": {},
        "notes": [],
    }

    def finish(message: str, result_value: bool, status: str) -> None:
        siemplify.result.add_result_json(out)
        siemplify.end(message, result_value=result_value, execution_state=status)

    try:
        collection = collection_param(
            siemplify.extract_action_param(param_name=PARAM_COLLECTION, print_value=True), REPORT_COLLECTIONS
        )
        report_id = report_id_param(siemplify.extract_action_param(param_name=PARAM_REPORT_ID, print_value=True))
        mask = siemplify.extract_action_param(
            param_name=PARAM_MASK, default_value=MASK_DEFAULT, input_type=bool, print_value=False
        )
        siemplify.LOGGER.info(
            "{}: {}".format(PARAM_MASK, "on" if mask else "off")
        )  # one line per run states the switch
        out.update({"collection": collection, "id": report_id})
        poller = GIBConnector(siemplify).init_action_poller()
    except Exception as exc:  # noqa: BLE001 - set-up only: parameters and credentials, no API call
        siemplify.LOGGER.error("{}\n{}".format(exc, traceback.format_exc()))
        finish(str(exc), False, EXECUTION_STATE_FAILED)
        return

    siemplify.LOGGER.info("Get Report: {} {}".format(collection, report_id))
    try:
        record = fetch_report(poller, collection, report_id, {"proven": False})
    except NotFoundException:
        siemplify.LOGGER.error(LOOKUP_404)
        finish(LOOKUP_404, False, EXECUTION_STATE_FAILED)
        return
    except Exception as exc:  # noqa: BLE001 - only API/SDK failures are translated, see classify()
        message = _failure_message(exc, collection)
        if message is None:
            raise
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return

    if record is None:
        out["notes"].append(NOT_FOUND_NOTE)
        siemplify.LOGGER.info("Get Report: {} {} - HTTP 404, no such report".format(collection, report_id))
        finish(
            f"No such report: {collection} {report_id} answered HTTP 404 ({NOT_FOUND_NOTE}).",
            False,
            EXECUTION_STATE_COMPLETED,
        )
        return

    title, dates, link = title_of(record), dates_of(record), portal_link_of(record)
    out.update({
        "found": True,
        "title": title,
        "dates": dates,
        "portal_link": link,
        "report": trim_report(record, collection, mask=mask),
    })
    cap_mb = getattr(siemplify, "max_json_result_size", 15) or 15
    if _sdk_size(out) > cap_mb * 1_048_576 * RESULT_SIZE_SHARE:
        out["report"] = {}
        out["notes"].append(OMITTED_NOTE)
        siemplify.LOGGER.warn(
            "Result JSON would exceed the platform's size limit: the report body is omitted, the summary kept"
        )
    siemplify.LOGGER.info("Get Report: {} {} - found, {} top-level keys".format(collection, report_id, len(record)))
    siemplify.create_case_insight(
        triggered_by=Config.PROVIDER_NAME,
        title=title or f"{collection} {report_id}",
        content=_insight_content(collection, report_id, title, dates, link),
        entity_identifier="",
        severity=0,
        insight_type=0,
    )
    message = (
        f"Got the {collection} report {report_id}"
        + (f": {title}." if title else ".")
        + (f" Portal: {link}" if link else "")
    )
    finish(message, True, EXECUTION_STATE_COMPLETED)


def run_attach_report_pdf() -> None:
    """Body of ``Attach Report PDF``: parameters, the record by id (it proves the id, names the attachment and, for an
    analytic report, carries ``file.name`` / ``file.hash``), one download, the magic / size / hash checks, the
    attachment, the result."""

    siemplify = SiemplifyAction()
    siemplify.script_name = Config.GC_ATTACH_REPORT_PDF_SCRIPT_NAME
    out: dict[str, Any] = {
        "collection": None,
        "id": None,
        "found": False,
        "attached": False,
        "size_bytes": None,
        "sha256": None,
        "filename": None,
        "notes": [],
    }

    def finish(message: str, result_value: bool, status: str) -> None:
        siemplify.result.add_result_json(out)
        siemplify.end(message, result_value=result_value, execution_state=status)

    try:
        collection = collection_param(
            siemplify.extract_action_param(param_name=PARAM_COLLECTION, print_value=True), PDF_COLLECTIONS
        )
        report_id = report_id_param(siemplify.extract_action_param(param_name=PARAM_REPORT_ID, print_value=True))
        asked_mb = _int_param(siemplify, PARAM_MAX_PDF_MB, MAX_PDF_MB_DEFAULT, 1, MAX_PDF_MB_ACCEPTED)
        cap_mb = min(asked_mb, MAX_PDF_MB_CAP)
        out.update({"collection": collection, "id": report_id})
        poller = GIBConnector(siemplify).init_action_poller()
    except Exception as exc:  # noqa: BLE001 - set-up only
        siemplify.LOGGER.error("{}\n{}".format(exc, traceback.format_exc()))
        finish(str(exc), False, EXECUTION_STATE_FAILED)
        return

    siemplify.LOGGER.info("Attach Report PDF: {} {} (cap {} MB)".format(collection, report_id, cap_mb))
    if asked_mb > cap_mb:
        out["notes"].append(CAP_LOWERED_NOTE.format(asked_mb, cap_mb))
        siemplify.LOGGER.warn(CAP_LOWERED_NOTE.format(asked_mb, cap_mb))
    state = {"proven": False}
    title: str | None = None
    expected_hash: str | None = None
    data: bytes | None = None
    try:
        # The record first, for every collection: it proves the id exists in the
        # *named* collection (an id of another feed is "no such report" here, never a PDF attributed to the wrong
        # collection), names the attachment, and makes a 404 on the PDF route its own outcome - a report without a
        # PDF - instead of "no such report". The record's 200 also proves the API URL, so no probe follows.
        record = fetch_report(poller, collection, report_id, state)
        if record is not None:
            title = title_of(record)
            out["found"] = True
            if collection == ANALYTIC:
                file_name, expected_hash, unverified = file_pointer(collection, report_id, record)
                if unverified:
                    out["notes"].append(unverified)
                    siemplify.LOGGER.warn("Attach Report PDF: {} {} - {}".format(collection, report_id, unverified))
                try:
                    data = _download(
                        siemplify,
                        collection,
                        report_id,
                        f"{ANALYTIC}{file_name}",
                        poller.download_analytic_report_pdf,
                        file_name,
                    )
                except NotFoundException:
                    # The record exists but its file pointer does not (a dangling
                    # `file.portalLink` has been seen to 404 persistently). Not "no such report".
                    raise IntegrationError(
                        f"Group-IB API answered HTTP 404 for the file of {collection} {report_id}: the record exists "
                        f"but its PDF pointer "
                        "does not resolve (a dangling file pointer). Nothing attached; report it to Group-IB.",
                        status=404,
                    ) from None
                except InputException:
                    # Belt and braces: file_pointer already refused dot segments; ciaops's own refusal is a wrong shape
                    # too.
                    raise UnexpectedResponseError(
                        f"{collection}/{report_id} answered a record whose 'file.name' cannot be requested as a path "
                        f"(a dot segment)"
                    ) from None
            else:
                try:
                    data = _download(
                        siemplify,
                        collection,
                        report_id,
                        f"common/threat/{report_id}/pdf",
                        poller.download_threat_pdf,
                        report_id,
                    )
                except NotFoundException:
                    data = None  # the report exists, its PDF does not
    except NotFoundException:
        siemplify.LOGGER.error(LOOKUP_404)
        finish(LOOKUP_404, False, EXECUTION_STATE_FAILED)
        return
    except Exception as exc:  # noqa: BLE001 - only API/SDK failures are translated, see classify()
        message = _failure_message(exc, collection)
        if message is None:
            raise
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return

    if record is None:
        out["notes"].append(NOT_FOUND_NOTE)
        siemplify.LOGGER.info("Attach Report PDF: {} {} - HTTP 404, no such report".format(collection, report_id))
        finish(
            f"No such report: {collection} {report_id} answered HTTP 404 ({NOT_FOUND_NOTE}).",
            False,
            EXECUTION_STATE_COMPLETED,
        )
        return
    if data is None:
        out["notes"].append(NO_PDF_NOTE)
        siemplify.LOGGER.info(
            "Attach Report PDF: {} {} - the record exists, common/threat/<id>/pdf answered HTTP 404".format(
                collection, report_id
            )
        )
        finish(
            f"The report {collection} {report_id} exists but has no PDF: common/threat/{report_id}/pdf answered HTTP "
            f"404 ({NO_PDF_NOTE}). "
            "Nothing attached; Get Report still returns the record.",
            False,
            EXECUTION_STATE_COMPLETED,
        )
        return

    size = len(data)
    out["size_bytes"] = size
    siemplify.LOGGER.info("Attach Report PDF: {} {} - {} bytes downloaded".format(collection, report_id, size))
    if not data.startswith(PDF_MAGIC):
        # The Content-Type lies live (octet-stream on the analytic route), so the magic decides - and the body,
        # which may be an error page, is never repeated.
        message = (
            f"Group-IB API answered something that is not a PDF for {collection} {report_id} (the body does not start "
            f"with %PDF-): "
            "nothing attached. The route may have answered an error page; re-run, and check the report in the portal."
        )
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    digest = hashlib.sha256(data).hexdigest()
    out["sha256"] = digest
    if size > cap_mb * 1_048_576:
        message = (
            f"The PDF of {collection} {report_id} is {size / 1_048_576:.1f} MB, above the {PARAM_MAX_PDF_MB} of "
            f"{cap_mb}: nothing attached. "
            f"A case attachment can be {MAX_PDF_MB_CAP} MB at most; fetch a larger report from the portal."
        )
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    if expected_hash and expected_hash != digest:
        message = (
            f"The downloaded PDF of {collection} {report_id} has sha256 {digest}, which does not match the record's "
            f"file.hash: "
            "nothing attached (the download is not the file the record describes; re-run)."
        )
        siemplify.LOGGER.error(message)
        finish(message, False, EXECUTION_STATE_FAILED)
        return

    filename = f"{report_id}.pdf"
    attachment_title = (
        f"{title} - Group-IB TI {collection} {report_id}" if title else f"Group-IB TI {collection} report {report_id}"
    )
    try:
        post_case_attachment(siemplify, case_attachment(siemplify, report_id, attachment_title, data))
    except Exception as exc:  # noqa: BLE001 - whatever the platform call raises: the file is not on the case
        too_big = (
            "attachment size" in str(exc).lower()
        )  # the platform's own words for it; "size" alone is in any HTML page
        message = (
            ATTACH_REFUSED_SIZE.format(collection, report_id, size / 1_048_576)
            if too_big
            else ATTACH_REFUSED.format(collection, report_id, _refusal_class(exc))
        )
        # The class only: the platform's answer may carry its own address and body.
        siemplify.LOGGER.error(
            "Attach Report PDF: {} {} - case attachment refused ({})".format(collection, report_id, _refusal_class(exc))
        )
        finish(message, False, EXECUTION_STATE_FAILED)
        return
    out.update({"attached": True, "filename": filename})
    finish(
        f"The PDF of {collection} {report_id} was attached to the case as {filename} ({size} bytes, sha256 {digest}).",
        True,
        EXECUTION_STATE_COMPLETED,
    )
