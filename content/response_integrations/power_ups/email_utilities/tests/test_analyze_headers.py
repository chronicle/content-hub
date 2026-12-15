# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for the Analyze Headers action.

All fixtures in this module are synthetic and no test reaches the network.
"""

from __future__ import annotations

import copy
import dataclasses
import datetime
import json
import socket
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import dns.resolver
import dnslib
import pytest
import tldextract
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from ..actions import AnalyzeHeaders

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

FROM_DOMAIN = "mail.example.com"
SPF_RECORD = "v=spf1 ip4:203.0.113.0/24 -all"
SOURCE_SERVER = "mx.example.net"
SOURCE_SERVER_IP = "203.0.113.25"
DEFAULT_OUTPUT_MESSAGE = "output message :"
FROM_HEADER_MISSING_OUTPUT_MESSAGE = (
    'The "From" header is missing from the provided headers, so the domain based checks '
    "(SPF, DMARC, MX and DNSSEC) were skipped. The relay, DKIM and ARC analysis was still "
    "performed."
)
FROM_DOMAIN_NOT_FOUND_OUTPUT_MESSAGE = (
    'No domain could be extracted from the "From" header, so the domain based checks '
    "(SPF, DMARC, MX and DNSSEC) were skipped. The relay, DKIM and ARC analysis was still "
    "performed."
)

HEADERS_WITHOUT_FROM: SingleJson = {
    "authentication-results": [
        "mx.example.net; dkim=pass header.i=@example.com header.s=selector1; spf=pass",
    ],
    "date": ["Wed, 2 Dec 2026 10:00:05 +0000"],
    "dkim-signature": [
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=selector1; "
        "h=from:date:subject; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=BBBBBBBB",
    ],
    "received": [
        "from relay.example.org by mx.example.net with ESMTPS id abc123; Wed, 2 Dec 2026 10:00:05 +0000",
        "from [203.0.113.5] by relay.example.org with ESMTP id def456; Wed, 2 Dec 2026 10:00:00 +0000",
    ],
    "received-spf": [
        "pass (mx.example.net: domain of sender@mail.example.com designates 203.0.113.5 "
        "as permitted sender) client-ip=203.0.113.5;",
    ],
    "subject": ["Quarterly policy reminder"],
}
HEADERS_WITH_FROM: SingleJson = {
    **HEADERS_WITHOUT_FROM,
    "from": ["Example Sender <sender@mail.example.com>"],
    "to": ["soc@example.net"],
    "message-id": ["<synthetic-id-0001@mail.example.com>"],
}

CHECKDMARC_RESULT: SingleJson = {
    "domain": FROM_DOMAIN,
    "base_domain": "example.com",
    "dnssec": False,
    "mx": {"hosts": [], "warnings": []},
    "spf": {"record": SPF_RECORD, "valid": True},
    "dmarc": {"record": "v=DMARC1; p=reject", "valid": True},
}
DENYLIST_INFO: SingleJson = {"blacklisted": False, "detected_by": {}, "categories": set()}
IP_WHOIS: SingleJson = {"asn": "64500"}
GEO_LOCATION: SingleJson = {"city": "Example City"}

EXPECTED_RELAY_INFO: list[SingleJson] = [
    {
        "blacklist_info": [DENYLIST_INFO],
        "from_ip_whois": IP_WHOIS,
        "by_ip_whois": IP_WHOIS,
        "time": datetime.datetime(2026, 12, 2, 10, 0, 0),
        "blacklisted": False,
        "from": "203.0.113.5",
        "from_geo": GEO_LOCATION,
        "by": "relay.example.org",
        "by_geo": GEO_LOCATION,
        "with": "esmtp",
        "delay": "*",
        "date": datetime.datetime(2026, 12, 2, 10, 0, 0, tzinfo=datetime.UTC),
    },
    {
        "blacklist_info": [DENYLIST_INFO],
        "from_ip_whois": IP_WHOIS,
        "by_ip_whois": IP_WHOIS,
        "time": datetime.datetime(2026, 12, 2, 10, 0, 5),
        "blacklisted": False,
        "from": "relay.example.org",
        "from_geo": GEO_LOCATION,
        "by": SOURCE_SERVER,
        "by_geo": GEO_LOCATION,
        "with": "esmtps",
        "delay": 5.0,
        "date": datetime.datetime(2026, 12, 2, 10, 0, 5, tzinfo=datetime.UTC),
    },
]
EXPECTED_ARC_VERIFY: SingleJson = {
    "result": "none",
    "details": [],
    "reason": "Message is not ARC signed",
}
EXPECTED_RESULT_WITH_FROM: SingleJson = {
    "From": "Example Sender <sender@mail.example.com>",
    "To": "soc@example.net",
    "Subject": "Quarterly policy reminder",
    "MessageID": "<synthetic-id-0001@mail.example.com>",
    "Date": "Wed, 2 Dec 2026 10:00:05 +0000",
    "FromDomain": FROM_DOMAIN,
    "FromParentDomain": "example.com",
    "MFromDomain": FROM_DOMAIN,
    "DmarcDomain": "example.com",
    "SPFDomain": FROM_DOMAIN,
    "SPF": {"record": SPF_RECORD, "valid": True, "Auth": True},
    "DMARC": {"record": "v=DMARC1; p=reject", "valid": True},
    "MX": {"hosts": [], "warnings": []},
    "DNSSec": False,
    "DKIMVerify": False,
    "ARCVerify": EXPECTED_ARC_VERIFY,
    "RelayInfo": EXPECTED_RELAY_INFO,
    "SourceServer": SOURCE_SERVER,
    "SourceServerIP": SOURCE_SERVER_IP,
    "StrongSPF": True,
}
EXPECTED_RESULT_WITHOUT_FROM: SingleJson = {
    "From": None,
    "To": None,
    "Subject": "Quarterly policy reminder",
    "MessageID": None,
    "Date": "Wed, 2 Dec 2026 10:00:05 +0000",
    "FromDomain": None,
    "FromParentDomain": None,
    "MFromDomain": None,
    "DmarcDomain": "example.com",
    "SPFDomain": FROM_DOMAIN,
    "SPF": {"Auth": False},
    "DMARC": None,
    "MX": None,
    "DNSSec": None,
    "DKIMVerify": False,
    "ARCVerify": EXPECTED_ARC_VERIFY,
    "RelayInfo": EXPECTED_RELAY_INFO,
    "SourceServer": SOURCE_SERVER,
    "SourceServerIP": SOURCE_SERVER_IP,
    "StrongSPF": False,
}


@dataclasses.dataclass(slots=True)
class NetworkMocks:
    """The mocked network dependencies of the Analyze Headers action.

    Attributes:
        check_domains: Mock of ``checkdmarc.check_domains``.
        tld_extract: Mock of ``tldextract.extract``, backed by the bundled suffix list.
        dns_queries: The (host name, query type) DNS questions sent with dnslib.
        blocked_connections: The attempts to open a real network connection.
    """

    check_domains: MagicMock
    tld_extract: MagicMock
    dns_queries: list[tuple[str, str]] = dataclasses.field(default_factory=list)
    blocked_connections: list[str] = dataclasses.field(default_factory=list)


def _mock_dns(monkeypatch: pytest.MonkeyPatch, mocks: NetworkMocks) -> None:
    """Replace the DNS lookups with canned answers.

    Args:
        monkeypatch: The pytest monkeypatch fixture.
        mocks: The mocks container which collects the DNS questions.
    """

    def send(record: dnslib.DNSRecord, *_: Any, **__: Any) -> bytes:
        host_name = str(record.q.qname).rstrip(".")
        query_type = dnslib.QTYPE[record.q.qtype]
        mocks.dns_queries.append((host_name, query_type))
        reply = record.reply()
        if (host_name, query_type) == (FROM_DOMAIN, "TXT"):
            reply.add_answer(dnslib.RR(host_name, dnslib.QTYPE.TXT, rdata=dnslib.TXT(SPF_RECORD)))
        elif host_name == SOURCE_SERVER:
            reply.add_answer(dnslib.RR(host_name, dnslib.QTYPE.A, rdata=dnslib.A(SOURCE_SERVER_IP)))
        else:
            reply.header.rcode = dnslib.RCODE.NXDOMAIN
        return reply.pack()

    monkeypatch.setattr(dnslib.DNSRecord, "send", send)
    monkeypatch.setattr(dns.resolver, "resolve", MagicMock(return_value=["203.0.113.10"]))
    monkeypatch.setattr(dns.resolver, "query", MagicMock(side_effect=dns.resolver.NXDOMAIN()))


def _block_real_connections(monkeypatch: pytest.MonkeyPatch, mocks: NetworkMocks) -> None:
    """Make every attempt to reach the network fail and record it.

    Args:
        monkeypatch: The pytest monkeypatch fixture.
        mocks: The mocks container which collects the blocked attempts.
    """

    def block(*args: Any, **__: Any) -> None:
        mocks.blocked_connections.append(repr(args[1:]))
        raise OSError("Network access is disabled in unit tests.")

    for method_name in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, method_name, block)
    monkeypatch.setattr(socket, "getaddrinfo", block)


@pytest.fixture
def network(monkeypatch: pytest.MonkeyPatch) -> NetworkMocks:
    """Mock every network dependency of the Analyze Headers action.

    Args:
        monkeypatch: The pytest monkeypatch fixture.

    Returns:
        The mocked network dependencies.
    """
    offline_tld_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
    mocks = NetworkMocks(
        check_domains=MagicMock(side_effect=lambda *_, **__: copy.deepcopy(CHECKDMARC_RESULT)),
        tld_extract=MagicMock(side_effect=offline_tld_extract),
    )
    denylist_checker = MagicMock()
    denylist_checker.check.return_value = MagicMock(**DENYLIST_INFO)
    ip_whois = MagicMock()
    ip_whois.lookup_rdap.return_value = IP_WHOIS
    geo_location = MagicMock()
    geo_location.to_json.return_value = json.dumps(GEO_LOCATION)

    monkeypatch.setattr(AnalyzeHeaders.checkdmarc, "check_domains", mocks.check_domains)
    monkeypatch.setattr(AnalyzeHeaders.tldextract, "extract", mocks.tld_extract)
    monkeypatch.setattr(AnalyzeHeaders.pydnsbl, "DNSBLIpChecker", MagicMock(return_value=denylist_checker))
    monkeypatch.setattr(AnalyzeHeaders.pydnsbl, "DNSBLDomainChecker", MagicMock(return_value=denylist_checker))
    monkeypatch.setattr(AnalyzeHeaders, "IPWhois", MagicMock(return_value=ip_whois))
    monkeypatch.setattr(AnalyzeHeaders.DbIpCity, "get", MagicMock(return_value=geo_location))
    monkeypatch.setattr(AnalyzeHeaders, "logger", MagicMock(), raising=False)
    _mock_dns(monkeypatch, mocks)
    _block_real_connections(monkeypatch, mocks)

    return mocks


def run_action(headers: SingleJson) -> MagicMock:
    """Run the Analyze Headers action.

    Args:
        headers: The value of the "Headers JSON" action parameter.

    Returns:
        The mocked SDK action object the action reported its results to.
    """
    siemplify = MagicMock()
    siemplify.extract_action_param.return_value = json.dumps(headers)
    AnalyzeHeaders.main(siemplify)

    return siemplify


@pytest.mark.parametrize("value", [None, "", 0, 42, ["sender@example.com"], {"a": "b"}])
def test_return_domain_without_text_returns_none(value: object) -> None:
    """Test return_domain returns None for missing or non-string values."""
    assert AnalyzeHeaders.return_domain(value) is None


@pytest.mark.parametrize(
    ("value", "expected_domain"),
    [
        ("Example Sender <sender@mail.example.com>", "mail.example.com"),
        ("sender@example.com", "example.com"),
        ("<sender@example.com>", "example.com"),
        ("undisclosed sender", None),
        ("sender@", None),
        ("<sender@>", None),
        ("sender@ ", None),
    ],
)
def test_return_domain_with_text(value: str, expected_domain: str | None) -> None:
    """Test return_domain extracts the domain of an e-mail address."""
    assert AnalyzeHeaders.return_domain(value) == expected_domain


def test_build_result_without_from_header(network: NetworkMocks) -> None:
    """Test buildResult returns a partial result when the "from" header is missing."""
    result = AnalyzeHeaders.buildResult(copy.deepcopy(HEADERS_WITHOUT_FROM), MagicMock())

    assert result == EXPECTED_RESULT_WITHOUT_FROM
    assert set(result) == set(EXPECTED_RESULT_WITH_FROM)
    network.check_domains.assert_not_called()
    network.tld_extract.assert_not_called()
    assert not [query for query in network.dns_queries if query[1] == "TXT"]
    assert network.blocked_connections == []


def test_build_result_without_from_header_uses_return_path(network: NetworkMocks) -> None:
    """Test buildResult still reads the envelope sender when "from" is missing."""
    headers = {**copy.deepcopy(HEADERS_WITHOUT_FROM), "return-path": ["<bounce@example.org>"]}

    result = AnalyzeHeaders.buildResult(headers, MagicMock())

    assert result == {**EXPECTED_RESULT_WITHOUT_FROM, "MFromDomain": "example.org"}
    assert network.blocked_connections == []


def test_build_result_with_from_header_is_unchanged(network: NetworkMocks) -> None:
    """Test buildResult returns the complete result when the "from" header exists."""
    result = AnalyzeHeaders.buildResult(copy.deepcopy(HEADERS_WITH_FROM), MagicMock())

    assert result == EXPECTED_RESULT_WITH_FROM
    assert list(result) == list(EXPECTED_RESULT_WITH_FROM)
    network.check_domains.assert_called_once_with([FROM_DOMAIN], include_tag_descriptions=True)
    network.tld_extract.assert_called_once_with(FROM_DOMAIN)
    assert (FROM_DOMAIN, "TXT") in network.dns_queries
    assert network.blocked_connections == []


def test_analyze_headers_without_from_header(network: NetworkMocks) -> None:
    """Test the action completes and reports the skipped checks without "from"."""
    siemplify = run_action(HEADERS_WITHOUT_FROM)

    siemplify.result.add_result_json.assert_called_once_with(EXPECTED_RESULT_WITHOUT_FROM)
    siemplify.result.add_json.assert_called_once_with("Headers", EXPECTED_RESULT_WITHOUT_FROM)
    siemplify.end.assert_called_once_with(
        FROM_HEADER_MISSING_OUTPUT_MESSAGE,
        None,
        EXECUTION_STATE_COMPLETED,
    )
    assert network.blocked_connections == []


def test_analyze_headers_with_from_header_without_domain(network: NetworkMocks) -> None:
    """Test the action completes when the "from" header has no e-mail domain."""
    expected_result = {**EXPECTED_RESULT_WITHOUT_FROM, "From": "undisclosed sender"}

    siemplify = run_action({**HEADERS_WITHOUT_FROM, "from": ["undisclosed sender"]})

    siemplify.result.add_result_json.assert_called_once_with(expected_result)
    siemplify.end.assert_called_once_with(
        FROM_DOMAIN_NOT_FOUND_OUTPUT_MESSAGE,
        None,
        EXECUTION_STATE_COMPLETED,
    )
    network.check_domains.assert_not_called()
    assert network.blocked_connections == []


def test_analyze_headers_with_from_header_is_unchanged(network: NetworkMocks) -> None:
    """Test the action output is unchanged when the "from" header exists."""
    siemplify = run_action(HEADERS_WITH_FROM)

    siemplify.result.add_result_json.assert_called_once_with(EXPECTED_RESULT_WITH_FROM)
    siemplify.result.add_json.assert_called_once_with("Headers", EXPECTED_RESULT_WITH_FROM)
    siemplify.end.assert_called_once_with(
        DEFAULT_OUTPUT_MESSAGE,
        None,
        EXECUTION_STATE_COMPLETED,
    )
    assert network.blocked_connections == []


@pytest.mark.parametrize("from_header", ["sender@", "<sender@>"])
def test_analyze_headers_with_from_header_with_empty_domain(network: NetworkMocks, from_header: str) -> None:
    """Test the action completes when the "from" address has no domain after the "@"."""
    expected_result = {**EXPECTED_RESULT_WITHOUT_FROM, "From": from_header}

    siemplify = run_action({**HEADERS_WITHOUT_FROM, "from": [from_header]})

    siemplify.result.add_result_json.assert_called_once_with(expected_result)
    siemplify.end.assert_called_once_with(
        FROM_DOMAIN_NOT_FOUND_OUTPUT_MESSAGE,
        None,
        EXECUTION_STATE_COMPLETED,
    )
    network.check_domains.assert_not_called()
    assert network.blocked_connections == []


@pytest.mark.parametrize("from_header", [None, []])
def test_analyze_headers_with_from_header_without_value(network: NetworkMocks, from_header: list[str] | None) -> None:
    """Test the action treats a "from" header without a value as a missing header."""
    siemplify = run_action({**HEADERS_WITHOUT_FROM, "from": from_header})

    siemplify.result.add_result_json.assert_called_once_with(EXPECTED_RESULT_WITHOUT_FROM)
    siemplify.end.assert_called_once_with(
        FROM_HEADER_MISSING_OUTPUT_MESSAGE,
        None,
        EXECUTION_STATE_COMPLETED,
    )
    network.check_domains.assert_not_called()
    assert network.blocked_connections == []


def test_coalesce_skips_empty_lists() -> None:
    """Test coalesce returns None or falls through to the next key when a list is empty."""
    assert AnalyzeHeaders.coalesce({"from": []}, "from") is None
    assert (
        AnalyzeHeaders.coalesce(
            {"to": [], "delivered-to": ["soc@example.net"]},
            "to",
            "delivered-to",
        )
        == "soc@example.net"
    )


@pytest.mark.parametrize("raw_headers_json", ["{not-valid-json", "", None])
def test_analyze_headers_with_malformed_json_fails_cleanly(
    network: NetworkMocks,
    raw_headers_json: str | None,
) -> None:
    """Test malformed Headers JSON fails cleanly via siemplify.end instead of crashing."""
    siemplify = MagicMock()
    siemplify.extract_action_param.return_value = raw_headers_json

    AnalyzeHeaders.main(siemplify)

    siemplify.result.add_result_json.assert_not_called()
    siemplify.result.add_json.assert_not_called()
    siemplify.LOGGER.error.assert_called_once()
    output_message, result_value, status = siemplify.end.call_args.args
    assert output_message.startswith("Failed to parse 'Headers JSON' parameter:")
    assert result_value is None
    assert status == EXECUTION_STATE_FAILED
    network.check_domains.assert_not_called()
    assert network.blocked_connections == []


@pytest.mark.parametrize("raw_headers_json", ["[]", "null", "123", '"plain-string"'])
def test_analyze_headers_with_non_object_json_fails_cleanly(
    network: NetworkMocks,
    raw_headers_json: str,
) -> None:
    """Test valid JSON that is not an object fails cleanly via siemplify.end."""
    siemplify = MagicMock()
    siemplify.extract_action_param.return_value = raw_headers_json

    AnalyzeHeaders.main(siemplify)

    siemplify.result.add_result_json.assert_not_called()
    siemplify.result.add_json.assert_not_called()
    siemplify.LOGGER.error.assert_called_once()
    siemplify.end.assert_called_once_with(
        "Failed to parse 'Headers JSON' parameter: expected a JSON object.",
        None,
        EXECUTION_STATE_FAILED,
    )
    network.check_domains.assert_not_called()
    assert network.blocked_connections == []
