"""core/transport.py: the response byte cap on
``osi/public_leak`` and the retries that respect the run's time budget.

With ciaops 3.4.0 the capped read is in the library's body-read hook
(``_read_body``), so the cap tests read through ``_read``; the run's deadline is the library's request time budget, so
the retry tests run against the library's ``SafeRetry`` under a budget.

These tests drive a real ``requests`` adapter with a fake urllib3 response: ``MockSession`` replaces the session's
``get``/``request`` and no transport adapter ever runs under it, so a cap tested through the mock API would pass with no
cap at all.
"""

from __future__ import annotations

import gzip
import io
import json

import pytest
import requests
from ciaops.transport.budget import TotalTimeoutExceeded, total_timeout_scope
from ciaops.transport.retry import BUDGET_STOP, SafeRetry
from requests.adapters import HTTPAdapter
from urllib3.exceptions import MaxRetryError
from urllib3.response import HTTPResponse

from group_ib_ti.core import feed, transport
from group_ib_ti.core.adapter import GroupIBTIPoller
from group_ib_ti.core.errors import IntegrationError, classify
from group_ib_ti.core.imc import build_imc_poller
from group_ib_ti.core.transport import (
    RESPONSE_BYTE_CAPS,
    CappedAdapter,
    DeadlineHolder,
    ResponseTooLarge,
)

API = "https://tap.group-ib.com/api/v2/"
MIB = 1024 * 1024
PENGUIN = "   .--.\n  |o_o |\n  |:_/ |\n //   \\ \\\n(|     | )\n/'\\_   _/`\\\n\\___)=(___/\n"


class CountingBody(io.RawIOBase):
    """A response body that counts how many bytes the client actually pulled off the wire."""

    def __init__(self, data: bytes) -> None:
        self._buf = io.BytesIO(data)
        self.served = 0

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        chunk = self._buf.read(len(b))
        b[: len(chunk)] = chunk
        self.served += len(chunk)
        return len(chunk)


def _prepared(path: str, **params) -> requests.PreparedRequest:
    return requests.Request("GET", API + path, params=params).prepare()


def _raw(data: bytes, headers: dict | None = None) -> tuple[HTTPResponse, CountingBody]:
    body = CountingBody(data)
    resp = HTTPResponse(body=body, headers=headers or {}, status=200, preload_content=False, decode_content=True)
    return resp, body


def _page(n_items: int, item_size: int, top: int = 1700000000000042) -> bytes:
    items = [{"id": f"leak-{i:04d}", "data": "x" * item_size, "seqUpdate": top} for i in range(n_items)]
    return json.dumps({"count": n_items, "seqUpdate": top, "items": items}).encode()


def _adapter(cap: int = 2 * MIB, chunk: int = 256 * 1024, deadline: float | None = None) -> CappedAdapter:
    holder = DeadlineHolder()
    holder.deadline = deadline
    adapter = CappedAdapter(deadline_holder=holder, caps={"osi/public_leak": cap})
    adapter.chunk_size = chunk
    return adapter


def _read(adapter: CappedAdapter, request: requests.PreparedRequest, resp: HTTPResponse) -> requests.Response:
    """What ``BodyRetryAdapter.send`` does with an answer whose headers arrived: build the response, then read its body
    through the adapter's ``_read_body`` (where the cap sits)."""
    response = adapter.build_response(request, resp)
    adapter._read_body(response)  # noqa: SLF001
    return response


class TestCap:
    def test_the_cap_is_32_mib_on_osi_public_leak_only(self) -> None:
        # Utils/graph gets an 8 MiB cap; osi/public_leak keeps 32 MiB.
        assert RESPONSE_BYTE_CAPS == {"osi/public_leak": 32 * MIB, "utils/graph": 8 * MIB}

    def test_a_content_length_over_the_cap_reads_no_body_byte(self) -> None:
        resp, body = _raw(b"x" * 1024, {"Content-Length": str(3 * MIB)})
        with pytest.raises(ResponseTooLarge) as raised:
            _read(_adapter(cap=2 * MIB), _prepared("osi/public_leak/updated", limit=10, seqUpdate=5), resp)
        assert body.served == 0
        assert raised.value.reason == "size" and raised.value.read_bytes == 0 and raised.value.limit == 10

    def test_a_chunked_body_over_the_cap_stops_within_one_chunk_of_it(self) -> None:
        chunk = 256 * 1024
        resp, body = _raw(_page(40, 256 * 1024))  # ~10 MiB, no Content-Length (the live answer: gzip + chunked)
        with pytest.raises(ResponseTooLarge) as raised:
            _read(_adapter(cap=2 * MIB, chunk=chunk), _prepared("osi/public_leak/updated", limit=10), resp)
        assert body.served <= 2 * MIB + 2 * chunk
        assert raised.value.reason == "size" and raised.value.cap_bytes == 2 * MIB

    def test_a_gzip_body_is_capped_on_its_decompressed_size(self) -> None:
        compressed = gzip.compress(_page(40, 256 * 1024))  # compresses to a few KB, decompresses to ~10 MiB
        resp, _ = _raw(compressed, {"Content-Encoding": "gzip"})
        with pytest.raises(ResponseTooLarge):
            _read(_adapter(cap=2 * MIB), _prepared("osi/public_leak/updated", limit=10), resp)

    def test_under_the_cap_the_response_parses_exactly_as_before(self) -> None:
        data = _page(3, 100)
        resp, _ = _raw(gzip.compress(data), {"Content-Encoding": "gzip"})
        response = _read(_adapter(), _prepared("osi/public_leak/updated", limit=10), resp)
        assert response.content == data
        assert response.json() == json.loads(data)

    def test_the_by_id_route_is_capped_too(self) -> None:
        resp, _ = _raw(b"y" * (3 * MIB))
        with pytest.raises(ResponseTooLarge):
            _read(_adapter(cap=2 * MIB), _prepared("osi/public_leak/0123456789abcdef"), resp)

    def test_other_routes_are_read_as_before_whatever_their_size(self) -> None:
        data = b'{"items": [], "pad": "' + b"z" * (3 * MIB) + b'"}'
        resp, _ = _raw(data, {"Content-Length": str(len(data))})
        response = _read(_adapter(cap=2 * MIB), _prepared("compromised/account_group/updated"), resp)
        assert response.content == data

    def test_a_corrupt_gzip_body_under_the_cap_raises_the_decoding_error_the_parent_retries_on(self) -> None:
        resp, _ = _raw(b"\x1f\x8b\x08\x00 not gzip at all", {"Content-Encoding": "gzip"})
        with pytest.raises(requests.exceptions.ContentDecodingError):
            _read(_adapter(), _prepared("osi/public_leak/updated"), resp)

    def test_the_parent_gzip_retry_loop_still_runs(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from ciaops.const import RequestConsts

        calls = []

        def fake_send(self, request, **kwargs):  # HTTPAdapter.send: build_response on a fresh, corrupt body each time
            calls.append(1)
            resp, _ = _raw(b"\x1f\x8b\x08\x00 not gzip at all", {"Content-Encoding": "gzip"})
            return self.build_response(request, resp)

        monkeypatch.setattr(HTTPAdapter, "send", fake_send)
        monkeypatch.setattr(
            "ciaops.transport.adapter.time.sleep", lambda seconds: None
        )  # ciaops 3.4.0 pauses 2/4/8 s between the reads
        with pytest.raises(requests.exceptions.ContentDecodingError):
            _adapter().send(_prepared("osi/public_leak/updated"))
        assert len(calls) == RequestConsts.TRANSIENT_RETRIES + 1

    def test_the_read_stops_at_the_run_deadline(self, monkeypatch: pytest.MonkeyPatch) -> None:
        ticks = iter(range(0, 10_000, 10))
        monkeypatch.setattr(feed, "_clock", lambda: next(ticks))
        resp, body = _raw(_page(4, 256 * 1024))  # ~1 MiB, under the cap
        with pytest.raises(ResponseTooLarge) as raised:
            _read(
                _adapter(cap=8 * MIB, chunk=64 * 1024, deadline=25),
                _prepared("osi/public_leak/updated", limit=10),
                resp,
            )
        assert raised.value.reason == "deadline"
        assert body.served < 1 * MIB

    def test_the_top_level_cursor_is_read_from_the_prefix_of_an_oversized_body(self) -> None:
        resp, _ = _raw(_page(1, 3 * MIB, top=1700000000000777))
        with pytest.raises(ResponseTooLarge) as raised:
            _read(_adapter(cap=2 * MIB), _prepared("osi/public_leak/updated", limit=1), resp)
        assert raised.value.top_seq == 1700000000000777

    def test_a_cursor_inside_an_item_is_never_taken_for_the_top_level_one(self) -> None:
        body = json.dumps({
            "count": 1,
            "items": [{"id": "a", "seqUpdate": 42, "data": "x" * (3 * MIB)}],
            "seqUpdate": 42,
        }).encode()
        resp, _ = _raw(body)
        with pytest.raises(ResponseTooLarge) as raised:
            _read(_adapter(cap=2 * MIB), _prepared("osi/public_leak/updated", limit=1), resp)
        assert raised.value.top_seq is None

    def test_no_body_byte_reaches_the_message(self) -> None:
        body = (
            json.dumps({"count": 1, "seqUpdate": 7, "items": [{"id": "a", "data": ""}]})[:-3] + PENGUIN * 400_000
        ).encode()
        resp, _ = _raw(body)
        with pytest.raises(ResponseTooLarge) as raised:
            _read(_adapter(cap=2 * MIB), _prepared("osi/public_leak/updated", limit=1, q="secret-value"), resp)
        message = str(raised.value)
        assert "o_o" not in message and "secret-value" not in message
        assert "osi/public_leak" in message and "2 MiB" in message and "page size 1" in message


class TestResponseTooLarge:
    def test_it_is_an_integration_error_with_its_own_transport_label(self) -> None:
        error = ResponseTooLarge("osi/public_leak", 10, 32 * MIB, 33 * MIB, "size")
        assert isinstance(error, IntegrationError) and classify(error) is error
        assert error.transport == "too_large"

    def test_it_is_never_a_requests_error_so_ciaops_cannot_wrap_it_with_the_url(self) -> None:
        assert not issubclass(ResponseTooLarge, requests.exceptions.RequestException)
        assert not issubclass(ResponseTooLarge, requests.exceptions.ContentDecodingError)

    def test_it_escapes_ciaops_send_request_unwrapped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        poller = GroupIBTIPoller(username="u", api_key="k", api_url=API)
        error = ResponseTooLarge("osi/public_leak", 10, 32 * MIB, 33 * MIB, "size")

        def raise_it(*args, **kwargs):
            raise error

        monkeypatch.setattr(poller._session, "get", raise_it)  # noqa: SLF001
        with pytest.raises(ResponseTooLarge) as raised:
            poller.send_request("osi/public_leak/updated", params={"q": "secret-value"})
        assert raised.value is error


class TestMounts:
    def test_the_ti_poller_mounts_the_capped_adapter_on_both_schemes(self) -> None:
        poller = GroupIBTIPoller(username="u", api_key="k", api_url=API)
        session = poller._session  # noqa: SLF001
        # The autouse fixture swaps the session for the mock one; the mount still happened on it.
        assert type(session.adapters["https://"]) is CappedAdapter
        assert type(session.adapters["http://"]) is CappedAdapter

    @pytest.mark.parametrize("retries", [None, 0])
    def test_both_imc_pollers_mount_it_too(self, retries) -> None:
        poller = build_imc_poller("u", "k", API, retries=retries)
        assert type(poller._session.adapters["https://"]) is CappedAdapter  # noqa: SLF001
        retry = poller._session.adapters["https://"].max_retries  # noqa: SLF001
        assert isinstance(retry, SafeRetry)  # The library's retry for the poller's policy (was DeadlineRetry)
        if retries == 0:
            assert retry.total == 0

    def test_the_retry_settings_pass_through_unchanged(self) -> None:
        from ciaops.const import RequestConsts

        poller = GroupIBTIPoller(username="u", api_key="k", api_url=API)
        retry = poller._session.adapters["https://"].max_retries  # noqa: SLF001
        assert retry.total == RequestConsts.RETRIES and retry.backoff_factor == RequestConsts.BACKOFF_FACTOR
        assert list(retry.status_forcelist) == list(RequestConsts.STATUS_CODE_FORCELIST)

    def test_set_deadline_reaches_the_mounted_adapter(self) -> None:
        # The retries read the deadline from the request's time budget (TestBudgetStopsTheRetries), so only
        # the adapter's capped read still holds the holder.
        poller = GroupIBTIPoller(username="u", api_key="k", api_url=API)
        poller.set_deadline(123.0)
        adapter = poller._session.adapters["https://"]  # noqa: SLF001
        assert adapter.deadline_holder.deadline == 123.0 and adapter.deadline_holder is poller.deadline_holder

    def test_ciaops_and_requests_private_names_this_relies_on_still_exist(self) -> None:
        # Version pin: the cap overrides two private ciaops hooks, uses one private helper and writes requests'
        # private content fields; a library upgrade that renames any of them must fail here, not silently drop the cap.
        import inspect

        from ciaops.const import TechnicalConsts
        from ciaops.pollers import base
        from ciaops.transport import adapter as library_adapter

        assert TechnicalConsts.library_version == "3.4.0"
        assert issubclass(CappedAdapter, library_adapter.BodyRetryAdapter)
        # the mount hook the mixin overrides, with the arguments it forwards
        assert list(inspect.signature(base.Poller._mount_policy).parameters) == [
            "self",
            "policy",
            "prefixes",
            "methods",
        ]  # noqa: SLF001
        assert "_mount_policy(" in inspect.getsource(base.Poller._mount_adapter_with_retries)  # noqa: SLF001
        assert "_mount_policy(" in inspect.getsource(base.Poller.set_retry_policy)
        # the body-read hook the adapter overrides: called on the instance, with the response alone
        assert list(inspect.signature(library_adapter.BodyRetryAdapter._read_body).parameters) == ["response"]  # noqa: SLF001
        assert "self._read_body(response)" in inspect.getsource(library_adapter.BodyRetryAdapter.send)
        assert callable(library_adapter._close_connection)  # noqa: SLF001
        assert {"resend_methods", "body_retries", "body_backoff", "identity_on_decode_error"} <= set(
            inspect.signature(library_adapter.BodyRetryAdapter.__init__).parameters
        )
        # every request - a generator's too - goes out through the public send_request, which takes the budget
        assert "total_timeout" in inspect.signature(base.Poller.send_request).parameters
        assert "_session" in vars(GroupIBTIPoller(username="u", api_key="k", api_url=API))
        response = requests.Response()
        assert hasattr(response, "_content") and hasattr(response, "_content_consumed")


def _retried_503(n: int = 2) -> tuple:
    from urllib3.util.retry import RequestHistory

    return (RequestHistory("GET", "/x", None, 503, None),) * n


class TestBudgetStopsTheRetries:
    """Retries on the library's ``SafeRetry`` inside a request's time
    budget (``total_timeout`` = what the run's deadline leaves, ``CappedTransportMixin.send_request``)."""

    @staticmethod
    def _retry(**kwargs) -> SafeRetry:
        return SafeRetry(total=6, allowed_methods=frozenset({"GET"}), **kwargs)

    def test_without_a_budget_it_retries_like_urllib3(self) -> None:
        after = self._retry(backoff_factor=0).increment(
            method="GET", url="/x", error=requests.exceptions.ConnectionError("drop")
        )
        assert isinstance(after, SafeRetry) and after.total == 5

    def test_no_further_attempt_once_the_budget_is_spent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("ciaops.transport.retry.remaining_time", lambda: -100.0)
        with pytest.raises(TotalTimeoutExceeded):
            self._retry(backoff_factor=0).increment(method="GET", url="/x", error=ConnectionError("drop"))

    def test_no_attempt_whose_backoff_would_cross_the_budget(self) -> None:
        retry = self._retry(backoff_factor=4).new(
            history=_retried_503()
        )  # two failures already: the next backoff is 16 s
        with total_timeout_scope(1), pytest.raises(TotalTimeoutExceeded):
            retry.increment(method="GET", url="/x", error=ConnectionError("drop"))

    def test_a_retry_after_wait_that_would_cross_the_budget_is_not_started(self) -> None:
        # A TI 429 carries `Retry-After`; the wait counted is the header's, not only the
        # (zero) backoff. With the answer in hand the library hands it back marked, so the status handler names it.
        response = HTTPResponse(body=b"", status=429, headers={"Retry-After": "30"}, preload_content=False)
        with total_timeout_scope(5), pytest.raises(MaxRetryError):
            self._retry(backoff_factor=0, status_forcelist=[429]).increment(method="GET", url="/x", response=response)
        assert isinstance(getattr(response, BUDGET_STOP, None), str)

    def test_a_short_retry_after_inside_the_budget_is_retried(self) -> None:
        response = HTTPResponse(body=b"", status=429, headers={"Retry-After": "1"}, preload_content=False)
        with total_timeout_scope(300):
            assert (
                self
                ._retry(backoff_factor=0, status_forcelist=[429])
                .increment(method="GET", url="/x", response=response)
                .total
                == 5
            )

    def test_a_deadline_stop_is_classified_as_the_budget_not_as_a_network_failure(self) -> None:
        from ciaops.exception import ConnectionException

        # the 3.2.1-era text (kind unset): still read
        text = (
            "Request to https://x/osi/public_leak/updated?q=v failed: Max retries exceeded (Caused by "
            "DeadlineReached('{}'))"
        ).format(transport.DEADLINE_MARKER)
        error = classify(ConnectionException(text))
        assert error is not None and error.transport == "deadline"
        assert "network or DNS" not in str(error) and "q=v" not in str(error)
