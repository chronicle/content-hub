"""Unit tests for Flare connector alert packaging / field mapping."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from ..core.AlertPackager import (
    _case_rule_generator,
    _description,
    _finding_title,
    _title,
    build_event_dict,
    create_alerts,
)
from ..core.constants import TYPE_DISPLAY_NAME, VENDOR_NAME

MOCKS = Path(__file__).parent / "mocks" / "packaging_events.json"


def _samples() -> list[dict]:
    return json.loads(MOCKS.read_text())


def _by_type(event_type: str) -> dict:
    for event in _samples():
        if event.get("event_type") == event_type:
            return event
    raise AssertionError(f"missing sample for {event_type}")


def test_title_prefers_top_level_title() -> None:
    event = {
        "title": "  Explicit Top Title  ",
        "metadata": {"type": "listing", "uid": "x"},
        "data": {"title": "Nested Title"},
    }
    assert _title(event) == "Explicit Top Title"


def test_title_falls_back_to_data_title_when_top_null() -> None:
    event = _by_type("listing")
    assert event.get("title") is None
    assert _title(event) == event["data"]["title"]


def test_title_falls_back_to_type_display_name() -> None:
    event = _by_type("leaked_credential")
    assert event.get("title") is None
    assert not event.get("data", {}).get("title")
    assert _title(event) == TYPE_DISPLAY_NAME["leaked_credential"]


def test_driller_source_code_display_name() -> None:
    assert TYPE_DISPLAY_NAME["driller_source_code"] == "Source code exposure"
    assert _title(_by_type("driller_source_code")) == (
        _by_type("driller_source_code")["data"]["title"]
    )


def test_build_event_dict_leaked_credential_fields() -> None:
    event = _by_type("leaked_credential")
    payload = build_event_dict(event, 1, 1, tenant_id=747671)

    assert payload["product_log_id"] == event["metadata"]["uid"]
    assert payload["Severity"] == "high"
    assert payload["severity"] == "high"
    assert payload["sa_rule_severity"] == "high"
    assert payload["status"] == "open"
    assert payload["event_type"] == "leaked_credential"
    assert payload["exposure_type"] == "leaked_credential"
    assert payload["DestinationUserName"] == event["data"]["identity_name"]
    assert payload["SourceUserName"] == event["data"]["identity_name"]
    assert payload["source_name"] == event["data"]["source"]["name"]
    assert payload["source_id"] == event["data"]["source"]["id"]
    assert payload["DestinationHostName"] == event["identifiers"][0]["name"]
    assert payload["identifier_id"] == str(event["identifiers"][0]["id"])
    assert payload["tenant_id"] == "747671"
    assert "password" not in payload
    assert "alert_id" not in payload


def test_build_event_dict_listing_threat_fields() -> None:
    event = _by_type("listing")
    payload = build_event_dict(event, 1, 1, tenant_id=1)

    assert payload["name"] == event["data"]["title"]
    assert payload["ThreatActor"] == event["data"]["actor"]["name"]
    assert payload["SourceUserName"] == event["data"]["actor"]["name"]
    assert payload["url"] == event["data"]["url"]
    assert payload["category"] == "Fraud"
    assert payload["price"] == "1.0" or payload["price"] == 1.0
    assert "is_carding" in payload["classification"]
    assert payload["description"]


def test_build_event_dict_driller_fields() -> None:
    event = _by_type("driller_source_code")
    payload = build_event_dict(event, 1, 1, tenant_id=1)

    assert payload["repository"] == event["data"]["repository"]
    assert payload["sha"] == event["data"]["sha"]
    assert payload["code_type"] == "code"
    assert payload["ThreatActor"] == event["data"]["actor"]["name"]
    assert payload["url"] == event["data"]["url"]


def test_grouping_uses_identifier_name_not_victim_domain(monkeypatch) -> None:
    from ..core import AlertPackager as packager_mod
    import soar_sdk.SiemplifyConnectorsDataModel as connectors_dm

    monkeypatch.setattr(packager_mod, "unix_now", lambda: 1_700_000_000_000)

    class FakeAlertInfo:
        def __init__(self) -> None:
            self.extensions = {}
            self.events = []
            self.case_tags = []

    monkeypatch.setattr(connectors_dm, "AlertInfo", FakeAlertInfo)
    siemplify = SimpleNamespace(
        context=SimpleNamespace(
            connector_info=SimpleNamespace(environment="Default Environment")
        )
    )
    event = {
        "metadata": {
            "uid": "document/cactus_blog/testbench_ransomware_2026-10-18",
            "type": "ransomleak",
            "severity": "critical",
        },
        "identifiers": [{"id": 23077811, "name": "testbench.qa.flared.io"}],
        "data": {
            "victim_information": {"domain": "flare.io", "name": "Flare"},
        },
        "event_type": "ransomleak",
    }
    payload = build_event_dict(event, 1, 1, tenant_id=747671)
    assert payload["DestinationHostName"] == "testbench.qa.flared.io"
    assert payload["victim_domain"] == "flare.io"

    alert = create_alerts([event], siemplify, tenant_id=747671)[0]
    assert alert.source_grouping_identifier == "testbench.qa.flared.io"
    assert alert.sourceGroupIdentifier == "testbench.qa.flared.io"

    event.pop("identifiers")
    ungrouped = create_alerts([event], siemplify, tenant_id=747671)[0]
    assert ungrouped.source_grouping_identifier == ""
    assert ungrouped.sourceGroupIdentifier == ""
    assert "DestinationHostName" not in build_event_dict(event, 1, 1)


def test_severity_uses_metadata_not_tenant_override(monkeypatch) -> None:
    from ..core import AlertPackager as packager_mod
    import soar_sdk.SiemplifyConnectorsDataModel as connectors_dm

    monkeypatch.setattr(packager_mod, "unix_now", lambda: 1_700_000_000_000)

    class FakeAlertInfo:
        def __init__(self) -> None:
            self.extensions = {}
            self.events = []
            self.case_tags = []

    monkeypatch.setattr(connectors_dm, "AlertInfo", FakeAlertInfo)
    siemplify = SimpleNamespace(
        context=SimpleNamespace(
            connector_info=SimpleNamespace(environment="Default Environment")
        )
    )
    event = {
        "metadata": {
            "uid": "driller/driller_github/testbench_source_code_2026-10-27",
            "type": "driller",
            "severity": "high",
        },
        "tenant_metadata": {
            "severity": {"original": "high", "override": "high"},
            "tags": ["Test 1"],
        },
        "identifiers": [{"id": 23077811, "name": "testbench.qa.flared.io"}],
        "data": {"title": "Secret File yaml/secret_secrets.yaml"},
        "event_type": "driller_source_code",
    }
    payload = build_event_dict(event, 1, 1, tenant_id=747671)
    assert payload["Severity"] == "high"
    assert payload["severity"] == "high"
    assert payload["sa_rule_severity"] == "high"
    alert = create_alerts([event], siemplify, tenant_id=747671)[0]
    assert alert.priority == 80
    assert alert.severity == "high"
    assert alert.sa_rule_severity == "high"
    assert alert.events[0]["Severity"] == "high"
    assert alert.events[0]["sa_rule_severity"] == "high"


def test_build_event_dict_null_safe_missing_nests() -> None:
    payload = build_event_dict({"metadata": {"uid": "a/b/c"}}, 1, 1)
    assert payload["product_log_id"] == "a/b/c"
    assert payload["status"] == "open"
    assert "DestinationUserName" not in payload
    assert "ThreatActor" not in payload


def test_description_strips_highlight_marks() -> None:
    event = {
        "metadata": {},
        "data": {},
        "highlights": {
            "main": ["Targets <mark>example.com</mark> today."],
            "main.specchar": ["ignored"],
        },
    }
    assert _description(event) == "Targets example.com today."


def test_case_rule_generator_uses_title_or_no_title() -> None:
    listing = _by_type("listing")
    assert _finding_title(listing) == listing["data"]["title"]
    assert _case_rule_generator(listing) == (
        f"{VENDOR_NAME}-{listing['data']['title']}"
    )

    leaked = _by_type("leaked_credential")
    assert _finding_title(leaked) == ""
    assert _case_rule_generator(leaked) == f"{VENDOR_NAME} - No Title"


def test_create_alerts_sets_name_and_description(monkeypatch) -> None:
    from ..core import AlertPackager as packager_mod
    import soar_sdk.SiemplifyConnectorsDataModel as connectors_dm

    monkeypatch.setattr(packager_mod, "unix_now", lambda: 1_700_000_000_000)

    class FakeAlertInfo:
        def __init__(self) -> None:
            self.extensions = {}
            self.events = []
            self.case_tags = []
            self.alert_metadata = {}

    monkeypatch.setattr(connectors_dm, "AlertInfo", FakeAlertInfo)

    siemplify = SimpleNamespace(
        context=SimpleNamespace(
            connector_info=SimpleNamespace(environment="Default Environment")
        )
    )
    event = _by_type("listing")
    alerts = create_alerts([event], siemplify, tenant_id=99)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.name == event["data"]["title"]
    assert alert.rule_generator == f"{VENDOR_NAME}-{event['data']['title']}-1"
    assert alert.source_system_url == event["metadata"]["flare_url"]
    assert alert.source_rule_identifier == event["metadata"]["uid"]
    assert alert.alert_metadata == {}
    assert alert.extensions["IngestIndex"] == 1
    assert event["data"]["content"] in alert.description
    assert alert.events[0]["ThreatActor"] == "Elan Sel'Sabagno"

    leaked = _by_type("leaked_credential")
    leaked_alert = create_alerts([leaked], siemplify, tenant_id=99)[0]
    assert leaked_alert.source_system_url == leaked["metadata"]["flare_url"]
    assert leaked_alert.source_rule_identifier == leaked["data"]["source"]["id"]
    assert leaked_alert.events[0]["SourceUserName"] == leaked["data"]["identity_name"]


def test_create_alerts_copies_alert_rule_into_metadata(monkeypatch) -> None:
    from ..core import AlertPackager as packager_mod
    import soar_sdk.SiemplifyConnectorsDataModel as connectors_dm

    monkeypatch.setattr(packager_mod, "unix_now", lambda: 1_700_000_000_000)

    class FakeAlertInfo:
        def __init__(self) -> None:
            self.extensions = {}
            self.events = []
            self.case_tags = []
            self.alert_metadata = {}

    monkeypatch.setattr(connectors_dm, "AlertInfo", FakeAlertInfo)
    siemplify = SimpleNamespace(
        context=SimpleNamespace(
            connector_info=SimpleNamespace(environment="Default Environment")
        )
    )
    event = _by_type("listing")
    event["_flare_alert_rule"] = {
        "alert_id": 437914,
        "alert_name": "Regression & Re-Testing",
        "alert_channel_id": 218400,
        "alert_channel_name": "Metron<>Flare",
        "alert_channel_type": "jira",
        "search_types": ["blog_post", "bot", "leak"],
        "risks": [2, 3, 4, 5],
    }
    alert = create_alerts([event], siemplify, tenant_id=99)[0]
    assert alert.source_rule_identifier == event["metadata"]["uid"]
    assert alert.alert_metadata["alert_id"] == 437914
    assert alert.alert_metadata == {
        "alert_id": 437914,
        "alert_name": "Regression & Re-Testing",
        "alert_channel_id": 218400,
        "alert_channel_name": "Metron<>Flare",
        "alert_channel_type": "jira",
        "search_types": "blog_post, bot, leak",
        "risks": "2, 3, 4, 5",
    }


def test_entity_fields_for_leaked_credential_identifier_and_user() -> None:
    event = _by_type("leaked_credential")
    payload = build_event_dict(event, 1, 1, tenant_id=1)
    assert payload["domain"] == event["identifiers"][0]["name"]
    assert payload["user"] == event["data"]["identity_name"]
    assert "ip" not in payload
    assert "hash" not in payload


def test_entity_fields_for_service_event() -> None:
    event = {
        "metadata": {"uid": "service/driller_shodan/x/1", "type": "service"},
        "identifiers": [{"id": 1, "name": "testbench.qa.flared.io"}],
        "data": {
            "url": "https://www.example.com",
            "ip_address": "192.0.2.10",
            "hostname": "www.example.com",
        },
        "event_type": "service",
    }
    payload = build_event_dict(event, 1, 1)
    assert payload["ip"] == "192.0.2.10"
    assert payload["hostname"] == "www.example.com"
    assert payload["domain"] == "testbench.qa.flared.io"
    assert payload["url"] == "https://www.example.com"


def test_entity_fields_for_stealer_log_victim() -> None:
    event = {
        "metadata": {"uid": "bot/russian_market/1", "type": "bot"},
        "identifiers": [{"id": 1, "name": "testbench.qa.flared.io"}],
        "data": {
            "victim_information": {"ip_address": "127.0.0.1", "username": "admin"},
        },
        "event_type": "bot",
    }
    payload = build_event_dict(event, 1, 1)
    assert payload["ip"] == "127.0.0.1"
    assert payload["user"] == "admin"


def test_ip_identifier_is_ip_not_domain() -> None:
    event = {
        "metadata": {"uid": "service/x/2", "type": "service"},
        "identifiers": [
            {"id": 1, "name": "198.51.100.7"},
            {"id": 2, "name": "testbench.qa.flared.io"},
        ],
        "data": {"ip_address": "198.51.100.7"},
        "event_type": "service",
    }
    payload = build_event_dict(event, 1, 1)
    assert payload["ip"] == "198.51.100.7"
    assert payload["domain"] == "testbench.qa.flared.io"


def test_commit_sha_and_credential_hash_are_not_file_hashes() -> None:
    event = _by_type("driller_source_code")
    assert event["data"]["sha"]
    payload = build_event_dict(event, 1, 1)
    assert payload["sha"] == event["data"]["sha"]
    assert "hash" not in payload

    credential = {
        "metadata": {"uid": "leaked_credential/s/1", "type": "leaked_credential"},
        "data": {"credential_hash": "a1b2c3d4e5f67890"},
        "event_type": "leaked_credential",
    }
    assert "hash" not in build_event_dict(credential, 1, 1)


def test_file_hash_only_from_real_hash_fields_and_valid_length() -> None:
    sha256 = "a" * 64
    event = {
        "metadata": {"uid": "x/y/z", "type": "driller"},
        "data": {"sha256": sha256, "md5": "not-a-hash", "sha1": "b" * 40},
        "event_type": "driller",
    }
    assert build_event_dict(event, 1, 1)["hash"] == f"{sha256},{'b' * 40}"


def test_multiple_values_are_comma_joined_and_deduped() -> None:
    event = {
        "metadata": {"uid": "x/y/z", "type": "service"},
        "identifiers": [
            {"id": 1, "name": "a.example.com"},
            {"id": 2, "name": "b.example.com"},
            {"id": 3, "name": "a.example.com"},
        ],
        "data": {
            "identity_name": "user@example.com",
            "victim_information": {"username": "user@example.com"},
            "actor": {"name": "actor1"},
        },
        "event_type": "service",
    }
    payload = build_event_dict(event, 1, 1)
    assert payload["domain"] == "a.example.com,b.example.com"
    assert payload["user"] == "user@example.com,actor1"


def test_build_event_dict_includes_alert_rule_fields() -> None:
    event = _by_type("listing")
    event["_flare_alert_rule"] = {
        "alert_id": 437914,
        "alert_name": "Regression & Re-Testing",
        "alert_channel_id": 218400,
        "alert_channel_name": "Metron<>Flare",
        "alert_channel_type": "jira",
        "search_types": ["blog_post", "bot", "leak"],
        "risks": [2, 3, 4, 5],
    }
    payload = build_event_dict(event, 1, 1, tenant_id=1)

    assert payload["alert_id"] == 437914
    assert payload["alert_name"] == "Regression & Re-Testing"
    assert payload["alert_channel_id"] == 218400
    assert payload["alert_channel_name"] == "Metron<>Flare"
    assert payload["alert_channel_type"] == "jira"
    assert payload["search_types"] == "blog_post, bot, leak"
    assert payload["risks"] == "2, 3, 4, 5"
    assert "_flare_alert_rule" not in payload["details"]
