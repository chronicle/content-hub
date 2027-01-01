"""core/errors.py: error classes, response shape guard, schema drift, interrupted drains."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from ciaops.exception import ConnectionException, NotFoundException

from group_ib_ti.core.errors import (
    ApiUnavailableError,
    CredentialsError,
    DrainInterrupted,
    IntegrationError,
    UnexpectedResponseError,
    classify,
    describe_shape,
    schema_drift,
    validate_response,
)
from group_ib_ti.core.feed import drain, raw_items


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("HTTP 401: Bad Credentials.", CredentialsError),
        ("HTTP 403: Something is wrong with your account.", CredentialsError),
        ("HTTP 429: Maximum number of requests per second reached", ApiUnavailableError),
        ("HTTP 500: There are some troubles on server", ApiUnavailableError),
        ("Unexpected HTTP status code: 503. Response: '<html>'", ApiUnavailableError),
        ("Retries exhausted for https://tap.group-ib.com/api/v2/x: ...", ApiUnavailableError),
        ("Request to https://tap.group-ib.com/api/v2/x timed out after 120s: ...", ApiUnavailableError),
        ("JSON decode error for https://tap.group-ib.com/api/v2/x: Expecting value", UnexpectedResponseError),
        ("HTTP 400: Bad Credentials or Wrong request. Server said: invalid query", IntegrationError),
    ],
)
def test_connection_exceptions_are_classified_by_their_status_text(text, kind) -> None:
    error = classify(ConnectionException(text))
    assert type(error) is kind
    assert error.user_message and "Traceback" not in error.user_message


@pytest.mark.parametrize(
    "detail",
    [
        'domains[3]: invalid value: "certificate.example"',
        "ips[0]: parsing failed: not an address",
        "query timed out on our side",
    ],
)
def test_a_4xx_status_wins_over_the_phrase_checks_on_the_server_body(detail) -> None:
    # ciaops quotes the server's 400 body; a host named "certificate…" or a body saying "failed:" or
    # "timed out" must not turn a per-batch 400 into a TLS, network or timeout failure.
    error = classify(ConnectionException(f"HTTP 400: Bad request. Server said: {detail}"))
    assert type(error) is IntegrationError and error.status == 400


@pytest.mark.parametrize(
    ("text", "status", "kept"),
    [
        (
            'HTTP 400: Bad Credentials or Wrong request. Server said: query: unexpected token "ZZMARKER.example"',
            400,
            "Bad Credentials or Wrong request",
        ),
        (
            'Unexpected HTTP status code: 422. Response: \'{"error": "ZZMARKER value echoed"}\'',
            422,
            "Unexpected HTTP status code: 422",
        ),
        ("HTTP 405: Method not allowed. Response: ZZMARKER", 405, "Method not allowed"),
    ],
)
def test_a_classified_4xx_message_drops_the_server_text(text, status, kept) -> None:
    # Ciaops appends the server's body ("Server said: …", "Response: …") and live it
    # echoes part of the query value. The status and ciaops's own sentence are kept; the tail never reaches run history.
    error = classify(ConnectionException(text))
    assert type(error) is IntegrationError and error.status == status
    for surface in (str(error), error.action_message):
        assert (
            str(status) in surface and kept in surface
        )  # ciaops phrases an unlisted status as "HTTP status code: 422"
        assert "ZZMARKER" not in surface and "Server said" not in surface and "Response:" not in surface


@pytest.mark.parametrize("param", ["pageToken", "syncToken", None])
def test_a_rejected_cursor_message_drops_the_server_detail(param) -> None:
    # ciaops words a cursor rejection "HTTP 400: the server rejected the pageToken:
    # <detail>. Discard ..." - the detail is server text and must not reach run history (unreachable today: a
    # corrupt pageToken answers 500).
    from ciaops.exception import InvalidCursorException

    error = classify(
        InvalidCursorException(cursor_param=param, cursor="ZZCURSOR", server_message="ZZMARKER invalid page token")
    )
    assert error is not None and error.status == 400
    for surface in (str(error), error.action_message):
        assert (
            "rejected the {}".format(param or "cursor") in surface
            and "ZZMARKER" not in surface
            and "ZZCURSOR" not in surface
        )


def test_retry_adapter_text_yields_the_status_and_a_url_free_message() -> None:
    # What ciaops raises after urllib3 gave up on 6 retries (no "HTTP ddd" in the text).
    text = (
        "Retries exhausted for https://tap.group-ib.com/api/v2/ioc/primary/updated?seqUpdate=1: "
        "HTTPSConnectionPool(host='tap.group-ib.com', port=443): Max retries exceeded with url: /x "
        "(Caused by ResponseError('too many 503 error responses'))"
    )
    error = classify(ConnectionException(text))
    assert isinstance(error, ApiUnavailableError) and error.status == 503
    assert "503" in error.user_message and "https" not in error.user_message


def test_ssl_and_connection_failures_name_the_cause_not_a_timeout() -> None:
    ssl = classify(
        ConnectionException("Request to https://x failed: HTTPSConnectionPool: SSLError(SSLCertVerificationError(...))")
    )
    assert isinstance(ssl, ApiUnavailableError) and "certificate" in ssl.user_message
    dns = classify(ConnectionException("Request to https://x failed: NameResolutionError(...)"))
    assert isinstance(dns, ApiUnavailableError) and "connect" in dns.user_message
    slow = classify(ConnectionException("Request to https://x timed out after 120s: ReadTimeout"))
    assert isinstance(slow, ApiUnavailableError) and "timeout" in slow.user_message


@pytest.mark.parametrize(
    "text",
    [
        'Request to https://x failed: SSLError(SSLError("TLS/SSL connection has been closed (EOF) (_ssl.c:1006)"))',
        "Request to https://x failed: SSLError(SSLEOFError(8, '[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in "
        "violation of protocol (_ssl.c:1006)'))",
    ],
)
def test_a_tls_close_mid_request_is_named_a_closed_connection_not_a_certificate_problem(text: str) -> None:
    # A server that closes a TLS connection surfaces as an SSLError, and "SSL" in the text
    # matched the certificate branch first - the message sent the operator to switch Verify SSL off. Same `tls`
    # transport
    # (the per-collection tolerances are unchanged); only the words change.
    error = classify(ConnectionException(text))
    assert isinstance(error, ApiUnavailableError) and error.transport == "tls"
    assert "closed" in error.user_message
    assert "certificate" not in error.user_message.lower() and "Verify SSL" not in error.user_message
    assert "https" not in error.user_message


def test_a_tls_eof_on_the_handshake_is_worded_neutrally_and_names_a_proxy() -> None:
    # "EOF occurred in violation of protocol" is the usual text of a handshake that a
    # TLS-inspecting proxy (or a version / SNI reject) cut short - the earlier wording denied exactly that cause ("not a
    # TLS
    # setup failure"). Neutral words: who closed it is unknown; a proxy is named as the thing to check.
    text = (
        "Request to https://x/api/v2/compromised/account_group/updated?q=v failed: Max retries exceeded with url: "
        "/api/v2/compromised/account_group/updated?q=v (Caused by SSLError(SSLEOFError(8, 'EOF occurred in violation "
        "of "
        "protocol (_ssl.c:1006)')))"
    )
    error = classify(ConnectionException(text))
    assert isinstance(error, ApiUnavailableError) and error.transport == "tls"
    message = error.user_message
    assert "not a TLS setup failure" not in message and "dropped connection" not in message
    assert "proxy" in message and "EOF" in message
    assert "after the SDK's retries" not in message  # urllib3's Retry does not cover body reads
    assert "certificate" not in message.lower() and "Verify SSL" not in message and "q=v" not in message


def test_a_closed_connection_message_does_not_claim_the_sdk_retried_it() -> None:
    # A close while the body is read is outside urllib3's Retry, so "after the SDK's retries" is not true for it.
    error = classify(
        ConnectionException("Request to https://x failed: ('Connection broken: IncompleteRead(0 bytes read)')")
    )
    assert isinstance(error, ApiUnavailableError) and error.transport == "connect"
    assert "closed during the request" in error.user_message and "after the SDK's retries" not in error.user_message


def test_a_genuine_certificate_failure_still_names_the_certificate() -> None:
    error = classify(
        ConnectionException(
            "Request to https://x failed: SSLError(SSLCertVerificationError(1, 'certificate verify failed'))"
        )
    )
    assert isinstance(error, ApiUnavailableError) and error.transport == "tls"
    assert "certificate" in error.user_message and "Verify SSL" in error.user_message


def test_not_found_and_unrelated_exceptions_are_left_to_the_caller() -> None:
    assert classify(NotFoundException("HTTP 404: Not found.")) is None
    assert classify(KeyError("x")) is None
    own = UnexpectedResponseError("x")
    assert classify(own) is own


def test_credentials_message_names_what_to_check_but_no_values() -> None:
    error = classify(ConnectionException("HTTP 401: Bad Credentials."))
    assert "API login" in error.user_message and "API key" in error.user_message
    assert error.status == 401


@pytest.mark.parametrize(
    ("endpoint", "body"),
    [
        ("ioc/primary/updated", {"items": [], "count": 0, "seqUpdate": 1}),
        ("compromised/breacheddb/updated", {"count": 1, "items": [{"id": ["x"]}], "seqUpdate": 2}),
        ("sequence_list", {"list": {"ioc/primary": 1}}),
        ("search", None),  # the documented no-hit answer
        ("search", [{"apiPath": "ioc/common"}]),
        ("user/granted_collections", []),
        # An unknown IP answers every WHOIS key with empty values: the keys are there, so the shape passes.
        (
            "utils/graph/ip",
            {
                "id": "",
                "start": "",
                "whois_history": [],
                "whois_summary": {"asn": "", "country": ""},
                "whoisHistory": [],
                "whoisSummary": {},
            },
        ),
        ("utils/graph/ip", {"whoisSummary": {"asn": "AS64496"}}),  # camelCase only
        ("utils/graph/domain", {"id": "x", "name": "example.com", "whois": [], "whois_history": [], "dns": []}),
        # A WHOIS key may be null when another one carries a value - only another type is a retyped key;
        # every present key null is an undocumented answer, not "no data".
        ("utils/graph/domain", {"name": "example.com", "whois": None, "whois_history": []}),
        ("utils/graph/ip", {"whois_summary": None, "whois_history": []}),
        # Inner shape: a WHOIS server that parsed nothing is legitimate ...
        (
            "utils/graph/domain",
            {
                "whois": [
                    {"server": "a", "parsed": []},
                    {"server": "b", "parsed": [{"field": "Registrar", "value": ["x"]}]},
                ]
            },
        ),
        (
            "utils/graph/domain",
            {"whois": [{"server": "a", "parsed": []}, {"server": "b", "parsed": []}], "whois_history": []},
        ),
        (
            "utils/graph/ip",
            {
                "whois_summary": {"asn": "", "country": ""},
                "whois_history": [{"data": [{"type": "inetnum", "parsed": []}]}],
            },
        ),
        ("utils/graph/ip", {"whois_summary": {"asn": "AS64496"}, "whois_history": [{"data": []}]}),
        # ... and so is the first cut's `{key, value}` entry (the fallback the code still reads).
        ("utils/graph/domain", {"whois": [{"parsed": [{"key": "Registrar", "value": "x"}]}]}),
        ("utils/graph/ip", {"whois_summary": {}, "whois_history": []}),  # an empty summary object: nothing to judge
        # One text value among objects is a partial drift the trim survives - only an
        # answer whose every value is an object is named (the mixed case keeps `found` readable).
        ("utils/graph/ip", {"whois_summary": {"asn": {"n": 1}, "country": "ZZ"}, "whois_history": []}),
        (
            "utils/graph/ip",
            {"whois_summary": {"asn": "", "descr": ["a", "b"]}, "whois_history": []},
        ),  # a list of text is a value
        (
            "utils/graph/domain",
            {
                "whois": [
                    {"parsed": [{"field": "Registrar", "value": [{"name": "x"}]}, {"field": "Status", "value": ["ok"]}]}
                ]
            },
        ),
        (
            "utils/graph/domain",
            {"whois": [{"parsed": [{"field": "Registrar", "value": []}]}]},
        ),  # no values at all: nothing to judge
        # One irregular element among well-formed ones is not a renamed element - the
        # trim
        # skips it; only a list whose every object lacks the inner list is named (the rows below in the failing set).
        (
            "utils/graph/ip",
            {
                "whois_summary": {"asn": "AS64496"},
                "whois_history": [
                    {"data": [{"type": "inetnum", "parsed": [{"field": "inetnum", "value": ["x"]}]}]},
                    {"data": None},
                    {"first_seen": "2026-01-01"},
                ],
            },
        ),
        (
            "utils/graph/ip",
            {
                "whois_summary": {"asn": "AS64496"},
                "whois_history": [
                    {
                        "data": [
                            {"type": "inetnum", "parsed": None},
                            {"type": "organisation", "parsed": [{"field": "org-name", "value": ["x"]}]},
                        ]
                    }
                ],
            },
        ),
        (
            "utils/graph/domain",
            {
                "whois": [
                    {"server": "a", "parsed": None},
                    {"server": "b", "parsed": [{"field": "Registrar", "value": ["x"]}]},
                ]
            },
        ),
        ("ioc/primary/abc123", "whatever"),  # by-id: no rule
        ("imc/incidents/updated", {"incidents": [], "nextSyncToken": ""}),  # IMC envelope
        ("ioc/primary/updated", {"items": [], "count": 0}),  # empty terminal page may omit the cursor
    ],
)
def test_documented_shapes_pass(endpoint, body) -> None:
    validate_response(endpoint, body)


@pytest.mark.parametrize(
    ("endpoint", "body", "fragment"),
    [
        ("ioc/primary/updated", None, "answered null"),
        ("ioc/primary/updated", [], "answered list[0]"),
        ("ioc/primary/updated", "oops", "answered str"),
        ("ioc/primary/updated", {"count": 0, "seqUpdate": 1}, "dict{count, seqUpdate}"),  # items renamed/missing
        ("ioc/primary/updated", {"items": {"a": 1}}, "dict{items}"),
        ("ioc/primary/updated", {"items": ["x", 1]}, "containing ['int', 'str']"),
        ("ioc/primary/updated", {"items": [{"id": "a"}], "count": 1}, "without a 'seqUpdate' cursor"),
        # A non-numeric cursor string crashed the cursor save after the alerts were
        # built.
        (
            "compromised/breacheddb/updated",
            {"items": [{"id": ["a"]}], "count": 1, "seqUpdate": "penguin-o_o"},
            "a non-numeric 'seqUpdate'",
        ),
        ("sequence_list", {"ioc/primary": 1}, "instead of an object with a 'list'"),
        ("search", {"hits": []}, "instead of a list or null"),
        ("user/granted_collections", {"collections": []}, "instead of a list"),
        # A graph object with none of the WHOIS keys is a renamed key, not an unknown value.
        (
            "utils/graph/ip",
            {"count": 0, "total": "oops"},
            "utils/graph/ip answered dict{count, total} instead of an object with a WHOIS key",
        ),
        ("utils/graph/ip", {"count": 0}, "whois_summary"),
        (
            "utils/graph/domain",
            {"id": "x", "whois_summary": {}},
            "utils/graph/domain answered dict{id, whois_summary} instead of an object with a WHOIS key",
        ),
        ("utils/graph/domain", {"count": 0}, "whois_history"),
        # `name` is not a WHOIS key (a body keeping `name` but renaming `whois` must not pass),
        # and a WHOIS key of another type is a retyped key - named with the key and the type it has, never a value.
        (
            "utils/graph/domain",
            {"id": "x", "name": "oops.example"},
            "utils/graph/domain answered dict{id, name} instead of an object with a WHOIS key",
        ),
        ("utils/graph/domain", {"name": "oops.example", "whois_records": []}, "instead of an object with a WHOIS key"),
        (
            "utils/graph/domain",
            {"name": "x", "whois": {}},
            "utils/graph/domain answered an object whose 'whois' is dict{} instead of a list",
        ),
        # The WHOIS history is never validated beyond its presence - its drift is
        # tolerated, pinned in test_get_whois_size_cap.py
        (
            "utils/graph/ip",
            {"whois_summary": "oops", "whois_history": []},
            "utils/graph/ip answered an object whose 'whois_summary' is str instead of an object",
        ),
        # The inner shape. Every WHOIS key null is not "no data" (an unknown domain is
        # a 404,
        # an unknown IP keeps its keys with empty values); a `whois[]` / `whois_history[].data[]` that holds objects but
        # no
        # `parsed[]` entry of the documented `{field, value[]}` form is a renamed element; an IP summary object without
        # one
        # WHOIS summary field is a renamed summary. Named by key names only.
        (
            "utils/graph/domain",
            {"name": "oops.example", "whois": None, "whois_history": None},
            "every WHOIS key (whois, whois_history) is null",
        ),
        ("utils/graph/ip", {"whois_summary": None, "whoisSummary": None, "whois_history": None}, "every WHOIS key"),
        (
            "utils/graph/domain",
            {"whois": [{"server": "oops", "parsed": [{"name": "Registrar", "value": ["oops"]}]}]},
            "utils/graph/domain answered whois[].parsed[] entries dict{name, value} instead of {field, value[]}",
        ),
        (
            "utils/graph/domain",
            {"whois": [{"server": "oops", "records": [{"field": "Registrar", "value": ["oops"]}]}]},
            "utils/graph/domain answered whois[] objects dict{records, server} instead of objects with a 'parsed' list",
        ),
        (
            "utils/graph/domain",
            {"whois": ["oops"]},
            "utils/graph/domain answered whois[] holding str instead of objects",
        ),
        (
            "utils/graph/ip",
            {"whois_summary": {"foo": "oops"}, "whois_history": []},
            "utils/graph/ip answered a whois_summary dict{foo} instead of one with a WHOIS summary field (asn, "
            "country, netname, descr, isp)",
        ),
        (
            "utils/graph/ip",
            {"summary": {"asn": "oops"}, "whois_history": [], "whoisHistory": []},
            "utils/graph/ip answered dict{summary, whoisHistory, whois_history} instead of an object with a WHOIS "
            "summary key (whois_summary, whoisSummary)",
        ),
        # A domain's `found` is read from `whois[]` - a body that keeps
        # `whois_history`
        # but renames `whois` is the same renamed-key class as the IP summary, not an empty record.
        (
            "utils/graph/domain",
            {"whois_records": [{"parsed": []}], "whois_history": [{"parsed": []}]},
            "utils/graph/domain answered dict{whois_history, whois_records} instead of an object with a 'whois' key",
        ),
        ("utils/graph/domain", {"whois_history": [{"parsed": []}]}, "instead of an object with a 'whois' key"),
        # The keys and labels survive but every value is an object (or, in `parsed[]`,
        # an
        # object or a list) - the trim would drop them all and the record would read as "not found" on a green run.
        (
            "utils/graph/ip",
            {"whois_summary": {"asn": {"n": "oops"}, "country": {"c": "oops"}, "netname": ""}, "whois_history": []},
            "utils/graph/ip answered a whois_summary dict{asn, country, netname} whose every summary value is an "
            "object instead of text",
        ),
        (
            "utils/graph/domain",
            {
                "whois": [
                    {
                        "parsed": [
                            {"field": "Registrar", "value": [{"name": "oops"}]},
                            {"field": "Status", "value": [["oops"]]},
                        ]
                    }
                ]
            },
            "utils/graph/domain answered whois[].parsed[] values that are all objects or lists instead of text",
        ),
    ],
)
def test_wrong_shapes_are_named_by_type_and_keys_never_values(endpoint, body, fragment) -> None:
    with pytest.raises(UnexpectedResponseError) as info:
        validate_response(endpoint, body)
    assert fragment in str(info.value)
    assert "oops" not in str(info.value)


def test_describe_shape_lists_keys_not_values() -> None:
    assert describe_shape({"password": "hunter2", "id": 1}) == "dict{id, password}"
    assert describe_shape([1, 2, 3]) == "list[3]"
    assert describe_shape(None) == "null"
    assert describe_shape(42) == "int"


def test_schema_drift_reports_new_and_missing_top_level_keys() -> None:
    expected = frozenset({"id", "login", "password"})
    assert schema_drift(expected, {"id": 1, "login": "x", "password": "y"}) == ([], [])
    assert schema_drift(expected, {"id": 1, "login": "x", "passwd": "y", "extra": 1}) == (
        ["extra", "passwd"],
        ["password"],
    )
    assert schema_drift(expected, "not a record") == ([], [])
    assert schema_drift(frozenset(), {"id": 1}) == ([], [])


def _portions_then(exc: BaseException):
    yield SimpleNamespace(raw_dict={"items": [1, 2], "seqUpdate": 11}, sequpdate=11)
    yield SimpleNamespace(raw_dict={"items": [3], "seqUpdate": 12}, sequpdate=12)
    raise exc


def test_drain_hands_back_consumed_portions_when_the_api_fails_mid_run() -> None:
    with pytest.raises(DrainInterrupted) as info:
        drain(_portions_then(ConnectionException("HTTP 503: ...")), raw_items)
    stopped = info.value
    assert stopped.records == [1, 2, 3]
    assert stopped.last_cursor == 12
    assert stopped.portions == 2  # complete portions consumed before the failure: the "pages were read" signal
    assert isinstance(stopped.error, ApiUnavailableError)
    assert stopped.user_message == stopped.error.user_message


def test_drain_failing_on_the_first_portion_reports_zero_portions() -> None:
    def first_fails():
        raise ConnectionException("HTTP 400: Bad request.")
        yield  # unreachable: makes this a generator

    with pytest.raises(DrainInterrupted) as info:
        drain(first_fails(), raw_items)
    assert info.value.portions == 0 and info.value.records == [] and info.value.status == 400


def test_drain_lets_unknown_errors_propagate_untouched() -> None:
    with pytest.raises(KeyError):
        drain(_portions_then(KeyError("bug")), raw_items)


# -- search, graph, transport labels, cursors --------------------------------------------------


def test_a_search_list_with_no_usable_hit_is_a_wrong_shape() -> None:
    # A list whose hits carry no string apiPath is not "no hits": it is an API change.
    with pytest.raises(UnexpectedResponseError) as info:
        validate_response("search", [{"path": "ioc/common", "count": 1}])
    assert (
        "search answered list[1]" in str(info.value)
        and "apiPath" in str(info.value)
        and "ioc/common" not in str(info.value)
    )
    validate_response(
        "search", [{"apiPath": ["not", "a", "string"]}, {"apiPath": "ioc/common"}]
    )  # one usable hit is enough


@pytest.mark.parametrize("body", [None, [], "x", 3])
def test_graph_routes_must_answer_an_object(body) -> None:
    with pytest.raises(UnexpectedResponseError) as info:
        validate_response("utils/graph/ip", body)
    assert "utils/graph/ip answered" in str(info.value) and "instead of an object" in str(info.value)
    validate_response("utils/graph/domain", {"whois": []})
    validate_response("utils/graph/ip", {"whois_summary": {}, "whois_history": []})
    with pytest.raises(UnexpectedResponseError):  # `found` is read from the summary, so an IP answer must carry it
        validate_response("utils/graph/ip", {"whois_history": []})
    with pytest.raises(UnexpectedResponseError):  # `name` alone is a renamed `whois`, not a record
        validate_response("utils/graph/domain", {"name": "example.com"})


def test_transport_failures_are_labelled_for_the_per_collection_tolerance() -> None:
    assert classify(ConnectionException("Request to https://x failed: NameResolutionError(...)")).transport == "connect"
    assert (
        classify(ConnectionException("Request to https://x failed: SSLError(SSLCertVerificationError(...))")).transport
        == "tls"
    )
    assert (
        classify(ConnectionException("Request to https://x timed out after 120s: ReadTimeout")).transport == "timeout"
    )
    assert classify(ConnectionException("Retries exhausted for https://x: ...")).transport == "retries"
    assert classify(ConnectionException("HTTP 503: x")).transport is None


def test_a_non_numeric_cursor_is_named_by_type_never_by_value() -> None:
    # The message names the key and the type; the server's value never reaches a message or a log.
    with pytest.raises(UnexpectedResponseError) as raised:
        validate_response(
            "compromised/breacheddb/updated", {"items": [{"id": ["a"]}], "count": 1, "seqUpdate": "penguin-o_o"}
        )
    assert "o_o" not in str(raised.value) and "seqUpdate" in str(raised.value)
    validate_response(
        "compromised/breacheddb/updated", {"items": [{"id": ["a"]}], "count": 1, "seqUpdate": "1790000000000000"}
    )  # digits pass


@pytest.mark.parametrize("cursor", ["²", "1790000000000000²", "١٧٩٠"])  # superscript two; Arabic-Indic digits
def test_a_cursor_of_non_ascii_digits_is_a_wrong_shape(cursor: str) -> None:
    # `str.isdigit()` is true for these, yet `int()` refuses "²" (and the save would carry a
    # non-ASCII cursor for the others): only ASCII decimal digits are a cursor.
    with pytest.raises(UnexpectedResponseError) as raised:
        validate_response("compromised/breacheddb/updated", {"items": [{"id": ["a"]}], "count": 1, "seqUpdate": cursor})
    assert cursor not in str(raised.value)
