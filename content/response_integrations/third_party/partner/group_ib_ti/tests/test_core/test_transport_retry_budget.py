"""The transport rides the library's retry policy and time budget (ciaops 3.4.0).

- the byte cap is mounted through the library's ``_mount_policy`` hook, so what is mounted is the library's
``SafeRetry``
  for the poller's ``RetryPolicy`` (a later ``set_retry_policy`` keeps the cap);
- a run deadline becomes the library's ``total_timeout`` on every request: nothing is sent once it has passed, and a
  first attempt is cut at the deadline instead of running its full read timeout;
- ``core.errors.classify`` reads the failure from the exception's attributes, the text only when they are unset;
- the server's own text (``server_message``, ``body``) decides, it is never repeated.
"""

from __future__ import annotations

import json
import logging

import pytest
import requests
from ciaops.exception import ConnectionException, ResponseShapeError
from ciaops.transport import RetryPolicy
from ciaops.transport.adapter import BodyRetryAdapter
from ciaops.transport.budget import BudgetTimeout, TotalTimeoutExceeded, total_timeout_scope
from ciaops.transport.retry import SafeRetry
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from requests.adapters import HTTPAdapter
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import get_report, get_ti_record, ping
from group_ib_ti.core import feed, transport
from group_ib_ti.core.adapter import GroupIBTIPoller
from group_ib_ti.core.errors import (
    ApiUnavailableError,
    CredentialsError,
    IntegrationError,
    UnexpectedResponseError,
    classify,
    status_of,
)
from group_ib_ti.core.imc import build_imc_poller
from group_ib_ti.core.ti_record import NOT_FOUND_IP_NOTE
from group_ib_ti.core.transport import CONNECTOR_BYTE_CAPS, RESPONSE_BYTE_CAPS, CappedAdapter, ResponseTooLarge

from ..common import CONFIG_PATH
from ..core.product import TI_FIXTURES, MockGroupIBTI
from ..fixtures.generate import REPORT_IDS
from ..test_actions.test_get_ti_record import params as record_params
from ..test_actions.test_get_ti_record import rows
from .test_transport import MIB, _adapter, _page, _prepared, _raw

API = "https://tap.group-ib.com/api/v2/"
PENGUIN = (TI_FIXTURES / "not_json_penguin.txt").read_text(encoding="utf-8")


def _poller() -> GroupIBTIPoller:
    return GroupIBTIPoller(username="u", api_key="k", api_url=API)


class TestMountsTheLibraryPolicy:
    def test_the_mounted_retry_is_the_librarys_for_the_pollers_policy(self) -> None:
        poller = _poller()
        adapter = poller.session.adapters["https://"]
        policy = RetryPolicy.default()
        assert type(adapter) is CappedAdapter and isinstance(adapter, BodyRetryAdapter)
        assert type(adapter.max_retries) is SafeRetry
        assert (
            adapter.max_retries.total == policy.retries
            and adapter.max_retries.max_retry_after == policy.max_retry_after
        )
        assert adapter.body_retries == policy.body_retries and adapter.body_backoff == policy.body_backoff
        assert adapter.resend_methods == frozenset(poller.REPEATABLE_METHODS)

    def test_a_route_policy_keeps_the_cap(self) -> None:
        poller = _poller()
        poller.add_byte_caps(CONNECTOR_BYTE_CAPS)
        poller.set_retry_policy(RetryPolicy.none(), routes=["osi/vulnerability"])
        adapter = poller.session.get_adapter(API + "osi/vulnerability/updated")
        assert type(adapter) is CappedAdapter and adapter.max_retries.total == 0 and adapter.body_retries == 0
        assert adapter.caps == {**RESPONSE_BYTE_CAPS, **CONNECTOR_BYTE_CAPS}
        assert adapter.deadline_holder is poller.deadline_holder

    def test_added_caps_survive_a_new_policy(self) -> None:
        poller = _poller()
        poller.add_byte_caps(CONNECTOR_BYTE_CAPS)
        poller.set_retry_policy(RetryPolicy(retries=2))
        adapter = poller.session.adapters["https://"]
        assert adapter.caps == {**RESPONSE_BYTE_CAPS, **CONNECTOR_BYTE_CAPS} and adapter.max_retries.total == 2
        assert adapter.deadline_holder is poller.deadline_holder

    def test_the_breached_poller_sends_strictly_once(self) -> None:
        # ciaops 3.4.0: `retries=0` alone would still read a failed body again three times; the breached route's 130 s
        # arithmetic needs one send, so the poller is built with RetryPolicy.none().
        poller = build_imc_poller("u", "k", API, retries=0)
        adapter = poller.session.adapters["https://"]
        assert type(adapter) is CappedAdapter and adapter.caps == RESPONSE_BYTE_CAPS
        assert adapter.max_retries.total == 0 and adapter.body_retries == 0
        assert poller.retry_policy == RetryPolicy.none() and poller.retries == 0

    def test_the_default_imc_poller_keeps_the_library_default(self) -> None:
        poller = build_imc_poller("u", "k", API)
        assert poller.retry_policy == RetryPolicy.default() and poller.retries is None

    def test_the_query_redaction_backstop_is_installed_with_every_poller(self) -> None:
        for name in transport.LIBRARY_LOGGERS:
            logging.getLogger(name).removeFilter(transport._REDACTION)  # noqa: SLF001
        _poller()
        assert all(transport._REDACTION in logging.getLogger(name).filters for name in transport.LIBRARY_LOGGERS)  # noqa: SLF001


class TestRunDeadlineIsTheRequestBudget:
    @pytest.fixture
    def sent(self, monkeypatch: pytest.MonkeyPatch) -> list[dict]:
        calls: list[dict] = []

        def record(self, endpoint, *args, **kwargs):
            calls.append({"endpoint": endpoint, **kwargs})
            return {"ok": True}

        from ciaops.pollers.base import Poller

        monkeypatch.setattr(Poller, "send_request", record)
        return calls

    def test_without_a_deadline_no_budget_is_set(self, sent: list[dict]) -> None:
        _poller().send_request("user/granted_collections", decode=False)
        assert sent[0].get("total_timeout") is None

    def test_a_deadline_becomes_the_time_left_on_every_request(
        self, monkeypatch: pytest.MonkeyPatch, sent: list[dict]
    ) -> None:
        now = [100.0]
        monkeypatch.setattr(feed, "_clock", lambda: now[0])
        poller = _poller()
        poller.set_deadline(130.0)
        poller.send_request("user/granted_collections", decode=False)
        now[0] = 125.0
        poller.send_request("user/granted_collections", decode=False)
        assert [call["total_timeout"] for call in sent] == [30.0, 5.0]

    def test_a_shorter_budget_of_the_callers_own_wins(self, monkeypatch: pytest.MonkeyPatch, sent: list[dict]) -> None:
        monkeypatch.setattr(feed, "_clock", lambda: 100.0)
        poller = _poller()
        poller.set_deadline(130.0)
        poller.send_request("user/granted_collections", decode=False, total_timeout=4)
        poller.send_request("user/granted_collections", decode=False, total_timeout=400)
        assert [call["total_timeout"] for call in sent] == [4, 30.0]

    def test_a_request_still_sent_past_the_deadline_gets_one_attempts_time(
        self, monkeypatch: pytest.MonkeyPatch, sent: list[dict]
    ) -> None:
        # The actions send some requests on purpose after the deadline (a first entity's lookup, the grant read).
        # The whole request, repeats included, has the 120 s read timeout.
        monkeypatch.setattr(feed, "_clock", lambda: 500.0)
        poller = _poller()
        poller.set_deadline(400.0)
        poller.send_request("user/granted_collections", decode=False)
        poller.send_request("user/granted_collections", decode=False, total_timeout=7)
        assert [call["total_timeout"] for call in sent] == [transport.PAST_DEADLINE_SECONDS, 7]
        assert transport.PAST_DEADLINE_SECONDS == 120.0

    def test_a_request_refused_under_the_old_marker_is_still_the_deadline(self) -> None:
        error = classify(ConnectionException("Request to /x not sent: {}".format(transport.DEADLINE_MARKER)))
        assert isinstance(error, ApiUnavailableError) and error.transport == "deadline"

    def test_the_imc_poller_gets_the_same_budget(self, monkeypatch: pytest.MonkeyPatch, sent: list[dict]) -> None:
        monkeypatch.setattr(feed, "_clock", lambda: 10.0)
        poller = build_imc_poller("u", "k", API)
        poller.set_deadline(70.0)
        poller.send_request("imc/public/v2/incidents/updated", decode=False)
        assert sent[0]["total_timeout"] == 60.0


class TestTheBudgetBoundsEveryAttempt:
    def test_the_first_attempt_is_cut_at_the_budget_not_at_the_read_timeout(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen: list = []

        def fake_send(self, request, **kwargs):
            seen.append(kwargs["timeout"])
            resp, _ = _raw(b"{}")
            return self.build_response(request, resp)

        monkeypatch.setattr(HTTPAdapter, "send", fake_send)
        with total_timeout_scope(5):
            _adapter().send(_prepared("compromised/account_group/updated"), timeout=120)
        (timeout,) = seen
        assert isinstance(timeout, BudgetTimeout) and 0 < timeout.read_timeout <= 5 and 0 < timeout.connect_timeout <= 5

    def test_without_a_budget_the_timeout_is_the_pollers_own(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: list = []

        def fake_send(self, request, **kwargs):
            seen.append(kwargs["timeout"])
            resp, _ = _raw(b"{}")
            return self.build_response(request, resp)

        monkeypatch.setattr(HTTPAdapter, "send", fake_send)
        _adapter().send(_prepared("compromised/account_group/updated"), timeout=120)
        assert seen == [120]

    def test_no_attempt_starts_with_the_budget_spent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list = []
        monkeypatch.setattr(HTTPAdapter, "send", lambda self, request, **kwargs: calls.append(1))
        monkeypatch.setattr("ciaops.transport.adapter.remaining_time", lambda: -1.0)
        with pytest.raises(TotalTimeoutExceeded):
            _adapter().send(_prepared("compromised/account_group/updated"), timeout=120)
        assert calls == []

    def test_a_body_cut_short_is_not_read_again_past_the_budget(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The library reads a dropped body again up to three times with 2/4/8 s pauses; a pause the budget
        # cannot hold is not started.
        calls: list = []

        def fake_send(self, request, **kwargs):
            calls.append(1)
            raise requests.exceptions.ContentDecodingError("synthetic cut")

        monkeypatch.setattr(HTTPAdapter, "send", fake_send)
        monkeypatch.setattr(
            "ciaops.transport.adapter.time.sleep", lambda seconds: pytest.fail("slept {} s".format(seconds))
        )
        with total_timeout_scope(1), pytest.raises(requests.exceptions.ContentDecodingError):
            _adapter().send(_prepared("compromised/account_group/updated"), timeout=120)
        assert len(calls) == 1

    def test_a_capped_read_stops_when_the_budget_runs_out(self, monkeypatch: pytest.MonkeyPatch) -> None:
        left = iter([5.0, 5.0, 5.0, -1.0] + [-1.0] * 100)
        monkeypatch.setattr(transport, "remaining_time", lambda: next(left))
        resp, body = _raw(_page(4, 256 * 1024))  # ~1 MiB, under the cap
        adapter = _adapter(cap=8 * MIB, chunk=64 * 1024)
        response = adapter.build_response(_prepared("osi/public_leak/updated", limit=10), resp)
        with pytest.raises(ResponseTooLarge) as raised:
            adapter._read_body(response)  # noqa: SLF001
        assert raised.value.reason == "deadline" and body.served < 1 * MIB

    def test_an_oversized_answer_is_not_sent_again(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list = []

        def fake_send(self, request, **kwargs):
            calls.append(1)
            resp, _ = _raw(_page(40, 256 * 1024))
            return self.build_response(request, resp)

        monkeypatch.setattr(HTTPAdapter, "send", fake_send)
        with pytest.raises(ResponseTooLarge):
            _adapter(cap=2 * MIB).send(_prepared("osi/public_leak/updated", limit=10), timeout=120)
        assert len(calls) == 1


URL = "https://tap.group-ib.com/api/v2/osi/public_leak/updated"


class TestClassifyReadsTheAttributes:
    def test_a_budget_stop_on_an_error_is_the_deadline(self) -> None:
        exc = ConnectionException(
            "Request to {} stopped: The request's time budget ran out before a repeat.".format(URL),
            kind="total_timeout",
        )
        error = classify(exc)
        assert isinstance(error, ApiUnavailableError) and error.transport == "deadline" and error.status is None

    def test_a_budget_stop_on_a_retried_status_is_the_deadline_not_the_status(self) -> None:
        text = (
            "Retries exhausted for {}; the request's time budget ran out before a repeat: HTTP 429: Too many "
            "requests. (Caused by ResponseError('too many 429 error responses'))"
        ).format(URL)
        error = classify(ConnectionException(text, kind="total_timeout", status_code=429, attempts=2))
        assert isinstance(error, ApiUnavailableError) and error.transport == "deadline"
        assert "unavailable (HTTP 429)" not in str(error)

    def test_a_wrong_shape_named_by_the_library_is_an_unexpected_response(self) -> None:
        error = classify(ResponseShapeError("hi/threat/updated: 'items' is a str, expected a list"))
        assert isinstance(error, UnexpectedResponseError) and error.kind == "unexpected_response"

    def test_a_wrong_shape_never_repeats_the_librarys_text(self) -> None:
        error = classify(ResponseShapeError("route answered {}".format(PENGUIN)))
        assert "o_o" not in str(error) and "o_o" not in error.action_message

    @pytest.mark.parametrize("status", [429, 500, 503])
    def test_an_exhausted_status_is_read_from_the_attribute(self, status: int) -> None:
        error = classify(
            ConnectionException(
                "Retries exhausted for {}: the server kept failing".format(URL),
                kind="status",
                status_code=status,
                attempts=7,
            )
        )
        assert (
            isinstance(error, ApiUnavailableError)
            and error.status == status
            and "unavailable (HTTP {})".format(status) in str(error)
        )

    @pytest.mark.parametrize("status", [401, 403])
    def test_credentials_are_read_from_the_attribute(self, status: int) -> None:
        error = classify(ConnectionException("the server refused", kind="status", status_code=status))
        assert isinstance(error, CredentialsError) and error.status == status

    def test_status_of_prefers_the_attribute(self) -> None:
        assert status_of(ConnectionException("HTTP 500 in a quoted value", status_code=404)) == 404
        assert status_of(ConnectionException("Unexpected HTTP status code: 418")) == 418

    def test_a_timeout_by_kind(self) -> None:
        error = classify(ConnectionException("Request to {} gave up".format(URL), kind="timeout"))
        assert isinstance(error, ApiUnavailableError) and error.transport == "timeout"

    def test_a_dropped_connection_by_kind(self) -> None:
        error = classify(ConnectionException("Request to {} ended early".format(URL), kind="dropped"))
        assert (
            isinstance(error, ApiUnavailableError)
            and error.transport == "connect"
            and "was closed during the request" in str(error)
        )

    def test_no_connection_by_kind(self) -> None:
        error = classify(ConnectionException("Request to {} got nowhere".format(URL), kind="connect"))
        assert (
            isinstance(error, ApiUnavailableError) and error.transport == "connect" and "network or DNS" in str(error)
        )

    def test_a_closed_connection_reported_as_connect_keeps_its_words(self) -> None:
        error = classify(
            ConnectionException(
                "Request to {} failed: ('Connection aborted.', RemoteDisconnected('x'))".format(URL), kind="connect"
            )
        )
        assert error.transport == "connect" and "was closed during the request" in str(error)

    def test_tls_by_kind_is_the_certificate_message(self) -> None:
        error = classify(ConnectionException("Request to {} could not be secured".format(URL), kind="tls"))
        assert isinstance(error, ApiUnavailableError) and error.transport == "tls" and "certificate" in str(error)

    def test_a_tls_close_by_kind_is_not_a_certificate_problem(self) -> None:
        error = classify(
            ConnectionException("Request to {} failed: EOF occurred in violation of protocol".format(URL), kind="tls")
        )
        assert (
            error.transport == "tls" and "closed the TLS connection" in str(error) and "certificate" not in str(error)
        )

    def test_a_body_that_is_not_json_by_kind(self) -> None:
        error = classify(
            ConnectionException("the answer of {} was unusable".format(URL), kind="not_json", status_code=200)
        )
        assert isinstance(error, UnexpectedResponseError) and "not JSON" in str(error)

    def test_a_body_that_cannot_be_decompressed_keeps_its_class(self) -> None:
        error = classify(
            ConnectionException("Failed to decompress response from {}: bad stream".format(URL), kind="body")
        )
        assert isinstance(error, UnexpectedResponseError) and "not JSON" in str(error)

    def test_a_body_cut_by_a_dropped_connection_is_a_closed_connection_not_a_wrong_body(self) -> None:
        # ciaops 3.4.0 gives kind "body" to both; the connection that dropped mid-read is not "not JSON".
        error = classify(
            ConnectionException(
                "Request to {} failed: ('Connection broken: IncompleteRead(10 bytes read)',)".format(URL), kind="body"
            )
        )
        assert (
            isinstance(error, ApiUnavailableError)
            and error.transport == "connect"
            and "was closed during the request" in str(error)
        )

    def test_a_client_error_never_repeats_the_servers_text(self) -> None:
        exc = ConnectionException(
            "HTTP 400: Bad request. Server said: {}".format(PENGUIN),
            kind="status",
            status_code=400,
            server_message=PENGUIN,
            body=PENGUIN,
        )
        error = classify(exc)
        assert type(error) is IntegrationError and error.status == 400
        assert "o_o" not in str(error) and "o_o" not in error.action_message

    @pytest.mark.parametrize(
        "kind",
        [
            "status",
            "total_timeout",
            "timeout",
            "dropped",
            "connect",
            "tls",
            "not_json",
            "body",
            "shape",
            "proxy",
            "other",
            None,
        ],
    )
    @pytest.mark.parametrize("status", [None, 400, 403, 429, 500])
    def test_the_servers_text_reaches_no_message_whatever_failed(self, kind, status) -> None:
        exc = ConnectionException(
            "the request failed", kind=kind, status_code=status, server_message=PENGUIN, body=PENGUIN
        )
        error = classify(exc)
        assert error is not None
        assert "o_o" not in str(error) and "o_o" not in error.user_message and "o_o" not in error.action_message


def _run(module, params) -> None:
    set_metadata(integration_config_file_path=CONFIG_PATH, parameters=params, entities=[])(module.main)()


SURFACE_ACTIONS = [
    ("ping", ping, "granted_collections", {}),
    ("get-report", get_report, "by_id", {"Report collection": "apt/threat", "Report ID": REPORT_IDS["apt/threat"]}),
    ("get-ti-record", get_ti_record, "by_id", record_params("suspicious_ip/tor_node", "198.51.100.7")),
]


class TestTheServersTextStaysOffEverySurface:
    """A 400 / 500 whose body is the penguin: as a JSON ``message`` (the library keeps it on ``server_message`` and
    quotes
    it), and as plain text (the library keeps it on ``body``). Neither reaches the result message, the JSON or a log."""

    @pytest.mark.parametrize("body", [{"code": 1, "message": PENGUIN}, PENGUIN], ids=["json-message", "plain-text"])
    @pytest.mark.parametrize("status", [400, 500])
    @pytest.mark.parametrize("action", SURFACE_ACTIONS, ids=[a[0] for a in SURFACE_ACTIONS])
    def test_the_penguin_never_escapes(
        self,
        action,
        status,
        body,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
    ) -> None:
        _, module, route, params = action
        gib.fail(route, status, body)

        with caplog.at_level("INFO"):
            _run(module, params)

        results = action_output.results
        assert results.execution_state.value in (EXECUTION_STATE_FAILED, EXECUTION_STATE_COMPLETED)
        assert "o_o" not in results.output_message
        assert "o_o" not in json.dumps(results.json_output.json_result if results.json_output else None)
        assert "o_o" not in caplog.text
        assert "Traceback" not in results.output_message


class TestNotFoundOnASuspiciousIpIsReadFromTheServersMessage:
    PARAMS = record_params("suspicious_ip/tor_node", "198.51.100.7")

    def test_a_plain_text_400_the_library_does_not_quote_is_still_not_found(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # ciaops 3.4.0 quotes a 400's explanation only when the body states one; the decision reads the exception's
        # attributes, not its message.
        gib.fail("by_id", 400, "IP address not found")

        _run(get_ti_record, self.PARAMS)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        (row,) = rows(action_output)
        assert row["found"] is False and row["note"] == NOT_FOUND_IP_NOTE

    def test_another_400_is_not_read_as_not_found(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.fail("by_id", 400, "the value could not be parsed")

        _run(get_ti_record, self.PARAMS)

        assert all(row.get("note") != NOT_FOUND_IP_NOTE for row in rows(action_output))


class TestOneBodyReReadOnPublicLeak:
    """the library reads a body that failed again up to three times (2, 4, 8 s pauses). On
    `osi/public_leak`, whose large answers the server closes at ~60 s, that is four closed downloads in a row in an
    action that sets no deadline (Get TI Record by ID, Resolve IMC Matches). Every poller the integration builds mounts
    that route with one re-read; every other route keeps the library's policy, and the byte cap stays on the mount."""

    LEAK = API + "osi/public_leak/updated"
    LEAK_BY_ID = API + "osi/public_leak/some-id"
    OTHER = API + "malware/cnc/updated"

    def _ti(self) -> GroupIBTIPoller:
        from group_ib_ti.core.adapter import PlaybookAdapter
        from group_ib_ti.core.config import Config

        creds = {
            "creds": {"api_key": "synthetic-key", "username": "analyst@example.com"}
        }  # the shape `GIBConnector.init_action_poller` builds
        return PlaybookAdapter(
            gib_creds_dict=creds, config_obj=Config, collections=[], mapping_config={}, api_url=API
        ).get_poller_object()

    def test_the_route_is_mounted_with_one_re_read_and_the_cap(self) -> None:
        poller = self._ti()
        for url in (self.LEAK, self.LEAK_BY_ID):
            adapter = poller.session.get_adapter(url)
            assert isinstance(adapter, CappedAdapter) and adapter.body_retries == 1
            assert adapter.caps["osi/public_leak"] == RESPONSE_BYTE_CAPS["osi/public_leak"]
        other = poller.session.get_adapter(self.OTHER)
        assert other.body_retries == RetryPolicy.default().body_retries == 3

    def test_only_the_body_re_reads_differ_from_the_pollers_policy(self) -> None:
        poller = self._ti()
        leak, other = poller.session.get_adapter(self.LEAK), poller.session.get_adapter(self.OTHER)
        assert (
            leak.max_retries.total == other.max_retries.total
            and leak.max_retries.status_forcelist == other.max_retries.status_forcelist
        )
        assert leak.body_backoff == other.body_backoff and leak.resend_methods == other.resend_methods

    def test_an_imc_poller_gets_it_and_the_one_send_poller_is_not_raised_to_one(self) -> None:
        # The one-send poller first: the test session is one object for every poller of a test (in production each
        # poller has its own), so a route mount of the usual poller would be seen through the other one.
        once = build_imc_poller("analyst@example.com", "synthetic-key", API, retries=0)
        assert once.session.get_adapter(self.LEAK_BY_ID).body_retries == 0
        usual = build_imc_poller("analyst@example.com", "synthetic-key", API)
        assert usual.session.get_adapter(self.LEAK_BY_ID).body_retries == 1
        assert usual.session.get_adapter(self.OTHER).body_retries == 3

    def test_a_later_cap_reaches_the_route_mount_too(self) -> None:
        poller = self._ti()
        poller.add_byte_caps(CONNECTOR_BYTE_CAPS)
        assert (
            poller.session.get_adapter(self.LEAK).caps["osi/vulnerability"] == CONNECTOR_BYTE_CAPS["osi/vulnerability"]
        )

    def test_a_dropped_body_on_the_route_is_sent_twice_in_all(self, monkeypatch: pytest.MonkeyPatch) -> None:
        poller = self._ti()
        adapter = poller.session.get_adapter(self.LEAK)
        sends: list[int] = []

        def send(self, request, **kwargs):  # the transport below the body read: every send "arrives", the read fails
            sends.append(1)
            response = requests.Response()
            response.status_code, response.request, response.url = 200, request, request.url
            return response

        def read(response) -> None:
            raise requests.exceptions.ChunkedEncodingError("Connection broken: IncompleteRead")

        monkeypatch.setattr(HTTPAdapter, "send", send)
        monkeypatch.setattr(adapter, "_read_body", read)
        monkeypatch.setattr("time.sleep", lambda seconds: None)
        with pytest.raises(requests.exceptions.RequestException):
            adapter.send(_prepared(self.LEAK))
        assert len(sends) == 2
