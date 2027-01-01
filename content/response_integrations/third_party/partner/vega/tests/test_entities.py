"""Which values of a signal and its raw events become entities of the SecOps case."""

from __future__ import annotations

from vega.core.alert_event_mapping import build_signal_summary_event_dict, build_vega_alert_event_dict
from vega.core.mapping import entity_bucket

SIGNAL = {
    "id": "0190a1b2-0000-7000-8000-000000000001",
    "name": "Impossible travel",
    "severity": "HIGH",
    "actors": [{"field": "actor.user.email_addr", "values": ["j.morgan@example.com"]}],
    "targets": [
        {"field": "dst_endpoint.hostname", "values": ["FIN-LT-0482"]},
        {"field": "device.uid", "values": ["a9f3-77c1"]},
    ],
}
NOW = 1_797_000_000_000


def test_source_and_destination_both_become_entities() -> None:
    raw = {"src_ip": "198.51.100.47", "dest_ip": "10.1.4.20", "src_user": "attacker", "dest_user": "j.morgan"}
    event = build_vega_alert_event_dict(SIGNAL, raw, NOW, NOW, 1)
    assert event["ip"] == "198.51.100.47,10.1.4.20"
    assert event["user"] == "attacker,j.morgan"


def test_normalized_field_names_are_recognised_flat_and_nested() -> None:
    raw = {
        "src_endpoint": {"ip": "198.51.100.47", "hostname": "vps-4471"},
        "dst_endpoint.ip": "10.1.4.20",
        "actor.user.name": "j.morgan",
        "http_request": {"user_agent": {"name": "curl/8.4"}, "url": {"url_string": "https://login.example.com/token"}},
        "file.hashes.sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "session.uid": "a9f3-77c1",
    }
    event = build_vega_alert_event_dict(SIGNAL, raw, NOW, NOW, 1)
    assert event["ip"] == "198.51.100.47,10.1.4.20"
    assert event["hostname"] == "vps-4471"
    assert event["user"] == "j.morgan"
    assert event["url"] == "https://login.example.com/token"
    assert event["hash"].startswith("9f86d081")
    assert "curl" not in event.get("user", "") and "a9f3-77c1" not in ",".join(
        str(v) for k, v in event.items() if k in ("user", "hostname")
    )


def test_a_field_name_that_only_sounds_like_an_entity_is_left_alone() -> None:
    assert entity_bucket("user_agent.name") is None
    assert entity_bucket("http_request.user_agent") is None
    assert entity_bucket("device.uid") is None
    assert entity_bucket("description") is None
    assert entity_bucket("src_endpoint.ip") == "ip"
    assert entity_bucket("user.email_addr") == "user"


def test_the_signals_actors_and_targets_are_entities_of_its_first_event_only() -> None:
    first = build_vega_alert_event_dict(SIGNAL, {"message": "sign-in"}, NOW, NOW, 0)
    second = build_vega_alert_event_dict(SIGNAL, {"message": "sign-in"}, NOW, NOW, 1)
    assert first["user"] == "j.morgan@example.com" and first["hostname"] == "FIN-LT-0482"
    assert "user" not in second and "hostname" not in second


def test_a_signal_without_raw_events_still_gives_the_case_its_entities() -> None:
    event = build_signal_summary_event_dict(SIGNAL, NOW, NOW)
    assert event["user"] == "j.morgan@example.com" and event["hostname"] == "FIN-LT-0482"


def test_a_value_the_ontology_would_split_is_not_carried() -> None:
    event = build_vega_alert_event_dict(SIGNAL, {"src_user": "Morgan, Jamie", "dest_user": "j.morgan"}, NOW, NOW, 1)
    assert event["user"] == "j.morgan"


def test_an_event_is_named_after_what_happened_not_after_its_source_type() -> None:
    named = build_vega_alert_event_dict(SIGNAL, {"activity_name": "Logon", "sourcetype": "okta:system"}, NOW, NOW, 0)
    unnamed = build_vega_alert_event_dict(SIGNAL, {"sourcetype": "okta:system"}, NOW, NOW, 0)
    assert named["name"] == "Logon"
    assert unnamed["name"] == "Impossible travel"
