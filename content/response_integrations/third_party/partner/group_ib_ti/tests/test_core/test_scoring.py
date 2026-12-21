"""core/scoring.py: bands, input guards, batching and key lookup."""

from __future__ import annotations

import pytest

from group_ib_ti.core.errors import UnexpectedResponseError
from group_ib_ti.core.scoring import (
    DEFAULT_SUSPICIOUS_THRESHOLD,
    HIGH,
    LOW,
    MALICIOUS,
    SCORING_BATCH_SIZE,
    SOURCE_API,
    SOURCE_DERIVED,
    SOURCE_NONE,
    SOURCE_UNAVAILABLE,
    SUSPICIOUS,
    UNKNOWN,
    classify_score,
    derived_from_cvss,
    derived_from_severity,
    internal_ip_reason,
    is_suspicious,
    normalize_domain,
    score_domains,
    score_ips,
    unsupported_domain_reason,
    unsupported_ip_reason,
)

_ANSWER = object()  # "answer from the map"


class FakePoller:
    """Records every scoring call and answers from a fixed map - echoing every value it was sent, as
    the live API does (an unknown value is riskScore 0 = no data), unless ``echo_unknown`` is off."""

    def __init__(self, items: dict[str, int], *, echo_unknown: bool = True) -> None:
        self.items = items
        self.echo_unknown = echo_unknown
        self.ip_calls: list[list[str]] = []
        self.domain_calls: list[list[str]] = []
        self.body = _ANSWER  # override to answer something else

    def _answer(self, field: str, values) -> dict:
        return {
            "items": {
                v: {field: v, "riskScore": self.items.get(v, 0)} for v in values if v in self.items or self.echo_unknown
            }
        }

    def get_ip_scoring(self, ips):
        self.ip_calls.append(list(ips))
        return self.body if self.body is not _ANSWER else self._answer("ip", ips)

    def get_domain_scoring(self, domains):
        self.domain_calls.append(list(domains))
        return self.body if self.body is not _ANSWER else self._answer("domain", domains)


@pytest.mark.parametrize(
    "score, label",
    [
        (None, UNKNOWN),
        (0, UNKNOWN),
        (1, LOW),
        (25, LOW),
        (39, LOW),
        (40, SUSPICIOUS),
        (59, SUSPICIOUS),
        (60, HIGH),
        (79, HIGH),
        (80, MALICIOUS),
        (100, MALICIOUS),
    ],
)
def test_bands_follow_the_ti_scoring_canon(score, label) -> None:
    # Calibration (ti-scoring.md): public resolvers 25 -> Low, a Tor exit 75 -> High, a known-bad domain 100.
    assert classify_score(score) == label


def test_zero_is_no_data_and_never_suspicious() -> None:
    assert DEFAULT_SUSPICIOUS_THRESHOLD == 60
    assert not is_suspicious(0, 1) and not is_suspicious(None, 1)
    assert is_suspicious(60, 60) and not is_suspicious(59, 60)


@pytest.mark.parametrize(
    "value, fragment",
    [
        ("2001:db8::1", "IPv6"),
        ("10.0.0.1", "private"),
        ("127.0.0.1", "private"),
        ("192.168.1.1", "private"),
        ("example.com", "not an IP"),
        ("198.51.100.1/24", "not an IP"),
    ],
)
def test_unsupported_ips_are_named_and_never_sent(value, fragment) -> None:
    # Live: the route answers a meaningless 0 for IPv6 and private space, HTTP 400 for anything unparseable.
    assert fragment in unsupported_ip_reason(value)
    poller = FakePoller({})
    scores = score_ips(poller, [value])
    assert poller.ip_calls == []
    assert scores[value].value is None and scores[value].source == SOURCE_NONE and fragment in scores[value].note


@pytest.mark.parametrize(
    "value, internal",
    [
        ("::1", True),
        ("fe80::1", True),
        ("fd00::5", True),
        ("fc00::", True),
        ("::", True),
        ("::ffff:10.0.0.1", True),
        ("::ffff:127.0.0.1", True),
        ("10.0.0.1", True),
        ("169.254.1.1", True),
        ("100.64.0.1", True),
        # Multicast and the deprecated site-local range never route on the public internet either.
        ("ff02::1", True),
        ("ff0e::1", True),
        ("fec0::1", True),
        ("224.0.0.1", True),
        ("239.255.255.250", True),
        # Global (the documentation prefixes and TEST-NET stay sendable - the fixtures live there; `is_private` would
        # say otherwise for 2001:db8::/32).
        ("2001:db8::1", False),
        ("::ffff:198.51.100.1", False),
        ("198.51.100.1", False),
        ("3fff::1", False),
        # IPv6 forms that carry an IPv4 inside follow the IPv4 rule - the well-known
        # NAT64
        # prefix 64:ff9b::/96, 6to4 2002::/16 and the deprecated IPv4-compatible ::/96; the local-use NAT64 prefix
        # 64:ff9b:1::/48 (RFC 8215) and the discard prefix 100::/64 are internal by definition.
        ("64:ff9b:1::a00:1", True),
        ("100::1", True),
        ("64:ff9b::10.0.0.1", True),
        ("64:ff9b::c633:6407", False),  # 198.51.100.7 behind the NAT64 prefix is sendable
        ("2002:a00:1::1", True),
        ("2002:c633:6407::1", False),
        ("::10.0.0.1", True),
        ("::7f00:1", True),
        ("::c633:6407", False),
    ],
)
def test_internal_addresses_of_both_versions_are_named_and_the_documentation_prefixes_are_not(value, internal) -> None:
    # The lookup and search actions skip internal identifiers of both IP versions,
    # while scoring/ip keeps its own IPv6-not-supported reason (checked below) - so this is a second helper.
    reason = internal_ip_reason(value)
    assert (reason is not None) is internal and (reason is None or "private" in reason)
    assert internal_ip_reason("not-an-ip") == "not an IP address"
    assert (
        internal_ip_reason("10.0.0.0/8") == "not an IP address"
    )  # a range is not an address (the actions skip it before this)
    if ":" in value:
        assert "IPv6" in unsupported_ip_reason(value)  # Get Risk Score's wording is unchanged


def test_public_ipv4_is_scored_and_the_rest_of_the_batch_survives_a_bad_value() -> None:
    poller = FakePoller({"203.0.113.5": 75})
    scores = score_ips(poller, ["203.0.113.5", "10.0.0.1", "203.0.113.5"])
    assert poller.ip_calls == [["203.0.113.5"]]  # deduplicated, the private one filtered out
    assert scores["203.0.113.5"].value == 75 and scores["203.0.113.5"].source == SOURCE_API
    assert scores["203.0.113.5"].classification == HIGH


def test_batches_of_fifty() -> None:
    values = [f"203.0.113.{i}" for i in range(1, 121)]
    poller = FakePoller({v: 10 for v in values})
    scores = score_ips(poller, values)
    assert [len(call) for call in poller.ip_calls] == [SCORING_BATCH_SIZE, SCORING_BATCH_SIZE, 20]
    assert len(scores) == 120 and all(s.value == 10 for s in scores.values())


def test_domains_are_looked_up_by_the_normalised_key() -> None:
    # The API echoes lowercased, dot-stripped keys; duplicates collapse (ti-scoring.md).
    assert normalize_domain("Example.COM.") == "example.com"
    poller = FakePoller({"example.com": 0, "bad.example": 100})
    scores = score_domains(poller, ["Example.COM.", "example.com", "BAD.example"])
    assert poller.domain_calls == [["bad.example", "example.com"]]
    assert scores["Example.COM."].value == 0 and scores["Example.COM."].classification == UNKNOWN
    assert scores["BAD.example"].value == 100 and scores["BAD.example"].classification == MALICIOUS


@pytest.mark.parametrize(
    "value", ["intranet.local", "fileserver", "localhost", "wiki.corp", "printer.home.arpa", "NAS.LAN."]
)
def test_internal_host_names_are_named_and_never_sent(value) -> None:
    # Nothing to find: these names never reach the public DNS. The documentation TLDs (.example,
    # .invalid, .test) stay sendable - the fixtures live there.
    poller = FakePoller({})
    scores = score_domains(poller, [value, "ioc-00000001.example"])
    assert poller.domain_calls == [["ioc-00000001.example"]]
    assert scores[value].value is None and scores[value].source == SOURCE_NONE and "internal" in scores[value].note


def test_a_batch_whose_keys_are_all_missing_is_a_wrong_shape_not_no_data() -> None:
    # The API echoes every value it was sent; "no data" is riskScore 0,
    # never an absent key. A batch with none of its keys echoed is a misroute or a changed API.
    poller = FakePoller({}, echo_unknown=False)
    with pytest.raises(UnexpectedResponseError) as info:
        score_ips(poller, ["203.0.113.9", "203.0.113.10"])
    assert "scoring/ip" in str(info.value) and "none of the" in str(info.value) and "203.0.113" not in str(info.value)


def test_a_batch_echoed_under_other_keys_fails_without_naming_any_value() -> None:
    # The server echoes a different key form (e.g. punycode for an IDN): wrong shape, FAILED - and the
    # message must not carry the echoed keys, which are indicator values.
    poller = FakePoller({})
    poller.body = {
        "items": {
            "192.0.2.77": {"ip": "192.0.2.77", "riskScore": 10},
            "192.0.2.78": {"ip": "192.0.2.78", "riskScore": 0},
        }
    }
    with pytest.raises(UnexpectedResponseError) as info:
        score_ips(poller, ["203.0.113.9"])
    text = str(info.value)
    assert "none of the 1 value" in text and "2 other key" in text
    assert "192.0.2" not in text and "203.0.113" not in text


def test_a_single_value_the_api_does_not_echo_has_no_score() -> None:
    # One key missing beside echoed ones: kept as "no data" (none), noted as not echoed.
    poller = FakePoller({"203.0.113.5": 75}, echo_unknown=False)
    scores = score_ips(poller, ["203.0.113.5", "203.0.113.9"])
    assert scores["203.0.113.5"].value == 75
    assert (
        scores["203.0.113.9"].value is None
        and scores["203.0.113.9"].source == SOURCE_NONE
        and "not echo" in scores["203.0.113.9"].note
    )


@pytest.mark.parametrize(
    ("entry", "fragment"),
    [
        ({"ip": "203.0.113.9", "risk_score": 75}, "risk_score"),
        ({"ip": "203.0.113.9", "riskScore": "75"}, "str"),
        ("75", "str"),
    ],
)
def test_a_present_but_malformed_entry_is_unavailable_not_no_score(entry, fragment) -> None:
    # A renamed key or a string score is API drift, not "no data": Get Risk Score must not write
    # Unknown over an earlier verdict on a green run because of it. Types and key names only in the note.
    poller = FakePoller({})
    poller.body = {"items": {"203.0.113.9": entry}}
    scores = score_ips(poller, ["203.0.113.9"])
    score = scores["203.0.113.9"]
    assert score.value is None and score.source == SOURCE_UNAVAILABLE
    assert "unexpected shape" in score.note and fragment in score.note and "75" not in score.note


@pytest.mark.parametrize(
    "body",
    [
        None,
        [],
        {"count": 0},
        {"items": []},
        "not json",
        {"203.0.113.1": {"ip": "203.0.113.1", "riskScore": 25}, "192.0.2.5": {"ip": "192.0.2.5", "riskScore": 0}},
    ],
)
def test_wrong_shape_is_an_unexpected_response_naming_the_route(body) -> None:
    poller = FakePoller({})
    poller.body = body
    with pytest.raises(UnexpectedResponseError) as info:
        score_ips(poller, ["203.0.113.1"])
    text = str(info.value)
    assert "scoring/ip" in text and "instead of" in text
    # A body keyed by the indicators themselves (the envelope dropped) is described by counts: the keys are values.
    assert "203.0.113" not in text and "192.0.2" not in text


def test_documentation_and_public_names_are_supported() -> None:
    for value in ("example.com", "ioc-00000001.example", "host.example.invalid", "a.test", "Example.COM."):
        assert unsupported_domain_reason(value) is None, value


def test_derived_scores_are_labelled() -> None:
    red = derived_from_severity("red")
    assert (red.value, red.source, red.classification) == (80, SOURCE_DERIVED, MALICIOUS)
    assert derived_from_severity("GREEN").value == 20
    assert derived_from_severity(None).source == SOURCE_NONE
    cvss = derived_from_cvss(8.1)
    assert (cvss.value, cvss.source, cvss.classification) == (81, SOURCE_DERIVED, MALICIOUS)
    assert derived_from_cvss(None).value is None and derived_from_cvss("n/a").source == SOURCE_NONE
    assert derived_from_cvss(10.0).value == 100
