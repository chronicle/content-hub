"""The ``utils/graph`` byte cap and the part of a capped answer that arrived.

Driven through a real ``CappedAdapter`` with a fake urllib3 body, as test_transport.py does: the mock session never runs
a transport adapter.

Interface pinned here: ``ResponseTooLarge.head`` holds the top-level fields that arrived complete
before the first history key (``whois_history`` / ``whoisHistory``); ``{}`` when none did or the route is not a graph
route.
"""

from __future__ import annotations

import json

import pytest

from group_ib_ti.core.transport import RESPONSE_BYTE_CAPS, CappedAdapter, DeadlineHolder, ResponseTooLarge

from .test_transport import (  # _read: the capped read sits in the library's body-read hook
    MIB,
    _prepared,
    _raw,
    _read,
)


def _adapter(cap: int) -> CappedAdapter:
    holder = DeadlineHolder()
    adapter = CappedAdapter(deadline_holder=holder, caps={"utils/graph": cap})
    adapter.chunk_size = 64 * 1024
    return adapter


def _history(size: int) -> list[dict]:
    """Registry snapshots padded to about ``size`` bytes of JSON (synthetic, no contact data)."""
    snapshot = {
        "first_seen": "2020-01-01",
        "last_seen": "2020-01-02",
        "data": [{"type": "inetnum", "parsed": [{"field": "netname", "value": ["SYNTH-NET"]}]}],
    }
    one = len(json.dumps(snapshot))
    return [snapshot] * (size // one + 1)


def _ip_body(history_bytes: int) -> bytes:
    # The key order of utils/graph/ip: the summary comes after the first history copy.
    body = {
        "id": "198.51.100.0-198.51.100.255",
        "start": "198.51.100.0",
        "end": "198.51.100.255",
        "provider": "Example Provider",
        "created_at": None,
        "updated_at": None,
        "whois_history": _history(history_bytes),
        "whois_summary": {
            "asn": "AS64496",
            "country": "ZZ",
            "netname": "EXAMPLE-NET",
            "isp": "",
            "descr": "",
            "phone": "",
        },
        "createdAt": None,
        "updatedAt": None,
        "whoisHistory": [],
        "whoisSummary": {},
    }
    return json.dumps(body).encode()


def _domain_body(history_bytes: int) -> bytes:
    # The key order of utils/graph/domain: the current record `whois[]` comes before the history.
    whois = [
        {
            "server": "whois.example",
            "level": "registrar",
            "checked_at": "2026-11-01",
            "checkedAt": True,
            "values": {},
            "response": "",
            "parsed": [
                {"field": "registrar", "value": ["Example Registrar"]},
                {"field": "creation_date", "value": ["2020-01-01T00:00:00Z"]},
            ],
        }
    ]
    body = {
        "id": "d1",
        "name": "example.com",
        "created_at": None,
        "updated_at": None,
        "is_sld": True,
        "zone": "com",
        "whois": whois,
        "whois_history": _history(history_bytes),
        "dns": [],
        "dns_list": [],
        "netoscope": [],
        "createdAt": None,
        "updatedAt": None,
        "isSld": True,
    }
    return json.dumps(body).encode()


class TestGraphCap:
    def test_utils_graph_is_capped_at_8_mib(self) -> None:
        # One RIR allocation can answer more than 100 MB; normal answers are far smaller.
        assert RESPONSE_BYTE_CAPS["utils/graph"] == 8 * MIB

    def test_the_osi_public_leak_cap_is_unchanged(self) -> None:
        assert RESPONSE_BYTE_CAPS["osi/public_leak"] == 32 * MIB

    @pytest.mark.parametrize("route", ["utils/graph/ip", "utils/graph/domain"])
    def test_both_graph_routes_are_capped_by_default(self, route) -> None:
        # The adapter as mounted (no caps argument): RESPONSE_BYTE_CAPS applies to both graph routes.
        body = _ip_body(9 * MIB) if route.endswith("ip") else _domain_body(9 * MIB)
        resp, served = _raw(body)
        adapter = CappedAdapter(deadline_holder=DeadlineHolder())
        with pytest.raises(ResponseTooLarge) as raised:
            _read(
                adapter,
                _prepared(route, ip="198.51.100.7") if route.endswith("ip") else _prepared(route, domain="example.com"),
                resp,
            )
        assert (
            raised.value.reason == "size"
            and raised.value.cap_bytes == 8 * MIB
            and served.served <= 8 * MIB + 2 * adapter.chunk_size
        )

    def test_a_graph_answer_under_the_cap_is_read_whole(self) -> None:
        body = _ip_body(100 * 1024)
        resp, _ = _raw(body)
        response = _read(_adapter(2 * MIB), _prepared("utils/graph/ip", ip="198.51.100.7"), resp)
        assert response.content == body


class TestHeadOfACappedAnswer:
    # The fields that arrived before the history are kept; the IP range (start/end) is in the first bytes.
    def test_an_ip_answer_keeps_its_range_and_provider(self) -> None:
        resp, _ = _raw(_ip_body(3 * MIB))
        with pytest.raises(ResponseTooLarge) as raised:
            _read(_adapter(2 * MIB), _prepared("utils/graph/ip", ip="198.51.100.7"), resp)
        head = raised.value.head
        assert (
            head["start"] == "198.51.100.0"
            and head["end"] == "198.51.100.255"
            and head["provider"] == "Example Provider"
        )
        assert (
            "whois_history" not in head and "whois_summary" not in head
        )  # the summary sits after the history: not received

    def test_a_domain_answer_keeps_its_whole_current_record(self) -> None:
        resp, _ = _raw(_domain_body(3 * MIB))
        with pytest.raises(ResponseTooLarge) as raised:
            _read(_adapter(2 * MIB), _prepared("utils/graph/domain", domain="example.com"), resp)
        head = raised.value.head
        assert head["name"] == "example.com" and head["whois"][0]["parsed"][0]["value"] == ["Example Registrar"]
        assert "whois_history" not in head

    def test_a_field_cut_by_the_cap_is_not_in_the_head(self) -> None:
        # The cap falls inside `provider`: only complete values are kept.
        body = json.dumps({
            "id": "r",
            "start": "198.51.100.0",
            "end": "198.51.100.255",
            "provider": "P" * (3 * MIB),
            "whois_history": [],
        }).encode()
        resp, _ = _raw(body)
        with pytest.raises(ResponseTooLarge) as raised:
            _read(_adapter(2 * MIB), _prepared("utils/graph/ip", ip="198.51.100.7"), resp)
        assert raised.value.head == {"id": "r", "start": "198.51.100.0", "end": "198.51.100.255"}

    def test_a_body_that_is_not_an_object_gives_an_empty_head(self) -> None:
        resp, _ = _raw(b"[" + b'"x",' * (1024 * 1024) + b'"x"]')
        with pytest.raises(ResponseTooLarge) as raised:
            _read(_adapter(2 * MIB), _prepared("utils/graph/ip", ip="198.51.100.7"), resp)
        assert raised.value.head == {}

    def test_the_head_never_reaches_the_message(self) -> None:
        resp, _ = _raw(_ip_body(3 * MIB))
        with pytest.raises(ResponseTooLarge) as raised:
            _read(_adapter(2 * MIB), _prepared("utils/graph/ip", ip="198.51.100.7"), resp)
        message = str(raised.value)
        assert "Example Provider" not in message and "198.51.100" not in message and "utils/graph" in message


class TestDeclaredLengthOnGraph:
    def test_a_declared_length_over_the_cap_still_streams_up_to_the_cap_for_the_head(self) -> None:
        # An identity answer carries Content-Length; raising
        # before
        # any byte left the head empty - no range, provider or memo. On utils/graph the declared length is ignored and
        # the
        # body is read up to the cap.
        body = _ip_body(3 * MIB)
        resp, served = _raw(body, {"Content-Length": str(len(body))})
        adapter = _adapter(2 * MIB)
        with pytest.raises(ResponseTooLarge) as raised:
            _read(adapter, _prepared("utils/graph/ip", ip="198.51.100.7"), resp)
        assert raised.value.head == {
            "id": "198.51.100.0-198.51.100.255",
            "start": "198.51.100.0",
            "end": "198.51.100.255",
            "provider": "Example Provider",
            "created_at": None,
            "updated_at": None,
        }
        assert served.served <= 2 * MIB + 2 * adapter.chunk_size  # still never read past the cap

    def test_other_capped_routes_still_refuse_a_declared_length_before_reading(self) -> None:
        caps = CappedAdapter(deadline_holder=DeadlineHolder(), caps={"osi/public_leak": 2 * MIB})
        resp, served = _raw(b"x" * 1024, {"Content-Length": str(3 * MIB)})
        with pytest.raises(ResponseTooLarge):
            _read(caps, _prepared("osi/public_leak/updated", limit="10"), resp)
        assert served.served == 0


class TestHeadNumberCutByTheCap:
    def test_a_number_cut_by_the_cap_does_not_enter_the_head(self) -> None:
        # A value counts only once its separator arrived - a number cut mid-digits must
        # not
        # enter the head as a shorter number.
        from group_ib_ti.core.transport import graph_head

        assert graph_head(b'{"id": "r", "start": "198.51.100.0", "count": 12345') == {
            "id": "r",
            "start": "198.51.100.0",
        }
        assert graph_head(b'{"id": "r", "count": 12345,') == {"id": "r", "count": 12345}
