"""core/ioc_feed.py: ioc/primary records -> IoC events, score filtering."""

from __future__ import annotations

import pytest

from group_ib_ti.core.ioc_feed import IOC_TYPES, extract_iocs, priority_for_scores, risk_level

from ..core.product import load_fixture


def _network(rid="n1", ip=(), domain=(), url=()):
    return {
        "id": rid,
        "type": "network",
        "dateFirstSeen": "2026-10-17T10:00:00Z",
        "dateLastSeen": "2026-10-17T22:18:41Z",
        "ip": [{"ip": v, **({"riskScore": s} if s is not None else {})} for v, s in ip],
        "domain": [{"domain": v, **({"riskScore": s} if s is not None else {})} for v, s in domain],
        "url": [{"url": v, **({"riskScore": s} if s is not None else {})} for v, s in url],
        "malwareList": [{"name": "Havoc"}, {"name": "Sliver"}],
        "threatList": [],
        "threatActorList": [],
        "tags": ["c2"],
        "evaluation": {"admiraltyCode": "B1", "TLP": "TLP:AMBER"},
        "source": "GIB",
    }


def _file(rid="f1", score=100):
    return {
        "id": rid,
        "type": "file",
        "hash": {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64, "other": []},
        "riskScore": score,
        "malwareList": [{"name": "TrickBot"}],
        "evaluation": {"admiraltyCode": "B3", "TLP": "TLP:AMBER"},
    }


def test_type_filters_are_the_exact_q_forms() -> None:
    # Bare `q=network` is a free-text match that also returns file records naming "network".
    # `all`: no type filter at all, never a bare `q`.
    assert IOC_TYPES == {"network": "type:network", "file": "type:file", "all": None}


@pytest.mark.parametrize(
    ("score", "level"),
    [
        (100, "Critical"),
        (90, "Critical"),
        (89, "High"),
        (80, "High"),
        (79, "Medium"),
        (50, "Medium"),
        (49, "Low"),
        (0, "Low"),
        (None, "Unknown"),
    ],
)
def test_risk_level_bands(score, level) -> None:
    assert risk_level(score) == level


def test_priority_is_the_band_of_the_highest_score() -> None:
    assert priority_for_scores([0, 95, None]) == 100
    assert priority_for_scores([85]) == 80
    assert priority_for_scores([60, 10]) == 60
    assert priority_for_scores([0]) == 40
    assert priority_for_scores([None, None]) == -1  # unscored only -> Informative
    assert priority_for_scores([]) == -1


def test_network_record_yields_one_event_per_element_with_its_own_score() -> None:
    record = _network(ip=[("198.51.100.1", 95), ("198.51.100.2", 0)], domain=[("ioc-1.example", None)])
    events = extract_iocs(record, "network")
    assert [(e["ioc_type"], e["ioc"], e["risk_score"], e["risk_level"]) for e in events] == [
        ("ip", "198.51.100.1", 95, "Critical"),
        ("ip", "198.51.100.2", 0, "Low"),
        ("domain", "ioc-1.example", None, "Unknown"),
    ]
    assert events[0]["malware"] == "Havoc, Sliver"
    assert events[0]["tlp"] == "TLP:AMBER"
    assert events[0]["record_id"] == "n1"


def test_min_score_prunes_per_element_and_unscored_switch_is_separate() -> None:
    record = _network(ip=[("198.51.100.1", 95), ("198.51.100.2", 0)], domain=[("ioc-1.example", None)])
    assert [e["ioc"] for e in extract_iocs(record, "network", min_score=80)] == ["198.51.100.1", "ioc-1.example"]
    assert [e["ioc"] for e in extract_iocs(record, "network", min_score=80, include_unscored=False)] == ["198.51.100.1"]
    assert [e["ioc"] for e in extract_iocs(record, "network", include_unscored=False)] == [
        "198.51.100.1",
        "198.51.100.2",
    ]
    assert extract_iocs(record, "network", min_score=96, include_unscored=False) == []


def test_file_record_is_one_event_with_all_three_hashes() -> None:
    (event,) = extract_iocs(_file(), "file")
    assert event["ioc_type"] == "hash"
    assert event["ioc"] == "c" * 64  # sha256 preferred as the primary value
    assert (event["md5"], event["sha1"], event["sha256"]) == ("a" * 32, "b" * 40, "c" * 64)
    assert event["risk_score"] == 100 and event["risk_level"] == "Critical"
    assert extract_iocs(_file(score=70), "file", min_score=80) == []
    assert extract_iocs(_file(score=None), "file", include_unscored=False) == []
    assert extract_iocs({"id": "x", "hash": {"other": []}}, "file") == []  # no usable hash


def test_every_event_carries_all_six_typed_fields_with_only_its_own_filled() -> None:
    # The ontology screen offers only the fields of one sample event of `ioc/primary` and does not take a typed
    # field name, so a URL sample would hide `ip`, `domain` and the hashes. Every event
    # carries all six ontology fields; the ones that are not its kind are empty strings (no entity is made from
    # them).
    network = extract_iocs(
        _network(ip=[("198.51.100.1", 95)], domain=[("ioc-1.example", None)], url=[("http://ioc-1.example/a", 50)]),
        "network",
    )
    files = extract_iocs(_file(), "file")
    typed = ("ip", "domain", "url", "sha256", "sha1", "md5")
    for event in network + files:
        assert all(key in event for key in typed), event
    by_kind = {e["ioc_type"]: e for e in network + files}
    assert [k for k in typed if by_kind["ip"][k]] == ["ip"] and by_kind["ip"]["ip"] == "198.51.100.1"
    assert [k for k in typed if by_kind["domain"][k]] == ["domain"]
    assert [k for k in typed if by_kind["url"][k]] == ["url"]
    assert [k for k in typed if by_kind["hash"][k]] == ["sha256", "sha1", "md5"]
    assert all(by_kind["ip"][k] == "" for k in typed if k != "ip")  # empty string, never None


def test_wrong_type_against_record_shape_yields_nothing_quietly() -> None:
    assert extract_iocs(_file(), "network") == []
    assert extract_iocs(_network(ip=[("198.51.100.1", 95)]), "file") == []
    assert extract_iocs(None, "network") == []


def test_real_pages_have_the_measured_shape() -> None:
    network = load_fixture("ioc_primary_network_page.json")["items"]
    events = [e for r in network for e in extract_iocs(r, "network")]
    assert len(events) == 5  # exactly one element per record
    assert sorted(e["risk_level"] for e in events) == ["Critical", "Critical", "Low", "Low", "Unknown"]
    files = load_fixture("ioc_primary_file_page.json")["items"]
    file_events = [e for r in files for e in extract_iocs(r, "file")]
    assert len(file_events) == 5 and all(e["risk_score"] == 100 for e in file_events)
    assert all(len(e["sha256"]) == 64 and len(e["md5"]) == 32 for e in file_events)
