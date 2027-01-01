"""core/case_feeds.py: the connector's scope and the record -> case rules."""

from __future__ import annotations

import pytest

from group_ib_ti.core.case_feeds import (
    CASE_COLLECTIONS,
    PRIORITY_BY_NAME,
    SEVERITY_TO_PRIORITY,
    get_path,
    priority_for,
    record_id,
    record_summary,
    record_time_ms,
)
from group_ib_ti.core.endpoints import endpoints_config
from group_ib_ti.core.feed import FEED_LIMITS
from group_ib_ti.core.mapping import mapping_config

SCOPE = {
    "compromised/account_group",
    "compromised/bank_card_group",
    "compromised/masked_card",
    "compromised/access",
    "compromised/breacheddb",
    "compromised/spd",
    "compromised/messenger",
    "compromised/discord",
    "darkweb/forums",
    "osi/public_leak",
    "osi/git_repository",
}


def test_scope_is_the_case_shaped_collections_and_no_ioc_feed() -> None:
    # The case-shaped collections, minus the deprecated compromised/imei.
    assert set(CASE_COLLECTIONS) == SCOPE
    assert not any(c.startswith(("ioc/", "malware/", "suspicious_ip/", "attacks/")) for c in CASE_COLLECTIONS)


def test_every_scoped_collection_is_known_to_mapping_endpoints_and_the_cap_table() -> None:
    assert SCOPE <= set(mapping_config)
    assert SCOPE <= set(endpoints_config["collections"])
    assert SCOPE <= set(FEED_LIMITS)


@pytest.mark.parametrize(
    ("severity", "expected"),
    [("red", 100), ("orange", 80), ("yellow", 60), ("green", 40), ("gray", -1), ("RED", 100)],
)
def test_severity_maps_to_a_named_priority(severity, expected) -> None:
    assert priority_for({"evaluation": {"severity": severity}}, PRIORITY_BY_NAME["Medium"]) == expected


def test_missing_or_unknown_severity_uses_the_default() -> None:
    assert priority_for({}, 60) == 60
    assert priority_for({"evaluation": None}, 60) == 60  # darkweb/forums: key present, null
    assert priority_for({"evaluation": {"severity": "purple"}}, 40) == 40
    assert set(SEVERITY_TO_PRIORITY.values()) <= set(PRIORITY_BY_NAME.values())


def test_record_id_handles_the_breacheddb_list_shape() -> None:
    assert record_id(CASE_COLLECTIONS["compromised/breacheddb"], {"id": ["c32327"]}) == "c32327"
    assert record_id(CASE_COLLECTIONS["compromised/account_group"], {"id": "7b0d"}) == "7b0d"
    assert record_id(CASE_COLLECTIONS["compromised/account_group"], {"id": None}) is None
    assert record_id(CASE_COLLECTIONS["compromised/breacheddb"], {"id": []}) is None


def test_record_time_takes_the_first_present_date_in_utc_ms() -> None:
    profile = CASE_COLLECTIONS["compromised/account_group"]
    assert record_time_ms(profile, {"dateLastSeen": "2026-10-12T10:11:12+00:00"}, 0) == 1791799872000
    assert record_time_ms(profile, {"dateLastSeen": None, "dateFirstSeen": "2026-10-12T10:11:12Z"}, 0) == 1791799872000
    # Date-only values (osi/git_repository) are midnight UTC.
    assert record_time_ms(CASE_COLLECTIONS["osi/git_repository"], {"dateDetected": "2026-10-12"}, 0) == 1791763200000
    assert record_time_ms(profile, {"dateLastSeen": "not a date"}, 42) == 42
    assert record_time_ms(profile, {}, 42) == 42


def test_summary_is_built_from_safe_fields_and_bounded() -> None:
    profile = CASE_COLLECTIONS["compromised/account_group"]
    assert record_summary(profile, {"service": {"domain": "mail.example.com"}, "login": "u@example.com"}) == (
        "mail.example.com / u@example.com"
    )
    assert record_summary(profile, {"id": "7b0d"}) == "7b0d"  # nothing else present
    long = record_summary(CASE_COLLECTIONS["darkweb/forums"], {"forum": "f", "topic": "t" * 500})
    assert len(long) == 120 and long.endswith("…")


def test_get_path_reads_nested_dicts_and_list_indexes() -> None:
    record = {"a": {"b": [{"c": 1}, {"c": 2}]}, "l": ["x"]}
    assert get_path(record, "a.b[1].c") == 2
    assert get_path(record, "l[0]") == "x"
    assert get_path(record, "a.b[5].c") is None
    assert get_path(record, "a.z") is None
    assert get_path(record, "l[0].c") is None
