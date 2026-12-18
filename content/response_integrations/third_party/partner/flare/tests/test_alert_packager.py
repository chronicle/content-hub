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
from ..core.constants import VENDOR_NAME

MOCKS = Path(__file__).parent / "mocks" / "packaging_events.json"


def _samples() -> list[dict]:
    return json.loads(MOCKS.read_text())


def _by_type(event_type: str) -> dict:
    for event in _samples():
        if event.get("event_type") == event_type:
            return event
    raise AssertionError(f"missing sample for {event_type}")


def test_title_prefers_md_schema_over_top_level_title() -> None:
    event = {
        "title": "  Explicit Top Title  ",
        "metadata": {"type": "listing", "uid": "x"},
        "data": {"title": "Nested Title"},
    }
    assert _title(event) == "Market listing: Nested Title"


def test_title_uses_md_schema_for_listing() -> None:
    event = _by_type("listing")
    assert event.get("title") is None
    assert _title(event) == f"Market listing: {event['data']['title']}"


def test_title_uses_md_template_when_both_titles_missing() -> None:
    event = {
        "event_type": "ransomleak",
        "title": None,
        "metadata": {"uid": "document/x/1", "type": "ransomleak", "severity": "critical"},
        "data": {"victim_information": {"name": "Flare"}},
    }
    assert _title(event) == "Ransomware leak: Flare"


def test_title_uses_md_template_for_leaked_credential() -> None:
    event = _by_type("leaked_credential")
    assert event.get("title") is None
    identity = event["data"]["identity_name"]
    source = event["data"]["source"]["name"]
    assert _title(event) == f"Leaked credential: {identity} ({source})"


def test_title_md_template_keeps_prefix_when_fields_missing() -> None:
    event = {
        "event_type": "forum_topic",
        "metadata": {"uid": "forum_topic/x/1", "type": "forum_topic"},
        "title": None,
        "data": {},
    }
    assert _title(event) == "Forum topic: "


def test_driller_source_code_uses_md_schema_title() -> None:
    event = _by_type("driller_source_code")
    assert event.get("title") in (None, "")
    assert _title(event) == (
        f"Source code: {event['data']['repository']}, {event['data']['title']}"
    )


def test_title_falls_back_to_feed_title_for_unknown_type() -> None:
    event = {
        "title": "Feed Title",
        "event_type": "totally_unknown_type",
        "metadata": {"uid": "x/1", "type": "totally_unknown_type"},
        "data": {},
    }
    assert _title(event) == "Feed Title"




def test_labels_then_details_flare_uid_flare_url_order() -> None:
    """Labels first (full set); then details, flare_uid, flare_url."""
    from ..core.event_type_field_mapping import map_event_type_fields

    event = {
        "event_type": "service",
        "metadata": {
            "uid": "service/driller_shodan/testbench.qa.flared.io/2026-11-01",
            "type": "service",
            "severity": "low",
            "flare_url": (
                "https://app.flare.io/#/service/driller_shodan/"
                "testbench.qa.flared.io/2026-11-01"
            ),
        },
        "data": {
            "ip_address": "87.98.154.146",
            "port": 80,
            "service": "http",
            "url": "http://testbench.qa.flared.io",
        },
        "identifiers": [{"id": 23077811, "name": "testbench.qa.flared.io"}],
    }
    labels = list(map_event_type_fields(event).keys())
    assert labels, "expected Flare Labels for service"
    payload = build_event_dict(event, 1, 1, tenant_id=747671)
    keys = list(payload.keys())

    # Every Label is present and appears before scaffolding.
    for label in labels:
        assert label in payload
    label_indexes = [keys.index(label) for label in labels]
    assert label_indexes == sorted(label_indexes)
    assert max(label_indexes) < keys.index("details")
    assert keys.index("details") < keys.index("flare_uid") < keys.index("flare_url")
    assert payload["flare_uid"] == event["metadata"]["uid"]
    assert payload["flare_url"]
    assert payload["details"]


def test_stealer_log_omits_absent_labels_and_keeps_present_ones_before_details() -> None:
    from ..core.event_type_field_mapping import map_event_type_fields

    event = {
        "event_type": "stealer_log",
        "metadata": {
            "uid": "stealer_log/example/1",
            "type": "stealer_log",
            "severity": "high",
            "flare_url": "https://app.flare.io/#/stealer_log/example/1",
        },
        "data": {
            "malware_information": {"malware_family": "Lumastealer"},
            "victim_information": {
                "username": "desktop-user",
                "ip_address": "203.0.113.24",
            },
            "stealer_browser": [
                {
                    "url": "https://example.com",
                    "username": "user",
                    "password": "secret",
                }
            ],
        },
    }
    labels = map_event_type_fields(event)
    assert labels
    assert "Malware family" in labels
    assert "Hostname" not in labels
    payload = build_event_dict(event, 1, 1, tenant_id=1)
    for label in labels:
        assert label in payload
    keys = list(payload.keys())
    assert keys.index(list(labels.keys())[-1]) < keys.index("details")

def test_build_event_dict_leaked_credential_fields() -> None:
    event = _by_type("leaked_credential")
    payload = build_event_dict(event, 1, 1, tenant_id=747671)

    assert payload["product_log_id"] == event["metadata"]["uid"]
    assert payload["severity"] == "high"
    assert payload["sa_rule_severity"] == "high"
    assert payload["status"] == "open"
    assert payload["event_type"] == "leaked_credential"
    assert "exposure_type" not in payload
    assert "event_class_id" not in payload
    assert "Severity" not in payload
    assert payload["DestinationUserName"] == event["data"]["identity_name"]
    assert payload["SourceUserName"] == event["data"]["identity_name"]
    assert payload["source_name"] == event["data"]["source"]["name"]
    assert payload["source_id"] == event["data"]["source"]["id"]
    assert payload["DestinationHostName"] == event["identifiers"][0]["name"]
    assert payload["identifier_id"] == str(event["identifiers"][0]["id"])
    assert payload["tenant_id"] == "747671"
    assert "password" not in payload
    assert "alert_id" not in payload
    # Flare Labels appear before scaffolding keys.
    assert list(payload.keys())[0] == "Identity"


def test_build_event_dict_listing_threat_fields() -> None:
    event = _by_type("listing")
    payload = build_event_dict(event, 1, 1, tenant_id=1)

    assert payload["name"] == f"Market listing: {event['data']['title']}"
    assert payload["ThreatActor"] == event["data"]["actor"]["name"]
    assert payload["SourceUserName"] == event["data"]["actor"]["name"]
    assert payload["Listing URL (text)"] == event["data"]["url"]
    assert payload["category"] == "Fraud"
    assert payload["Price"] == "1.0 usd"
    assert payload["Classified as"] == "Carding"
    assert payload["description"]


def test_build_event_dict_driller_fields() -> None:
    event = _by_type("driller_source_code")
    payload = build_event_dict(event, 1, 1, tenant_id=1)

    assert payload["Repository"] == event["data"]["repository"]
    assert payload["Commit, kind"] == f"{event['data']['sha']}, {event['data']['type']}"
    assert payload["ThreatActor"] == event["data"]["actor"]["name"]
    assert payload["Source URL"] == event["data"]["url"]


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
    monkeypatch.setattr(packager_mod, "AlertInfo", FakeAlertInfo)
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
    assert payload["Victim domain"] == "flare.io"

    alert = create_alerts([event], siemplify, tenant_id=747671)[0]
    assert alert.source_grouping_identifier == (
        "testbench.qa.flared.io.ransomleak.critical"
    )
    assert alert.sourceGroupIdentifier == (
        "testbench.qa.flared.io.ransomleak.critical"
    )
    assert alert.extensions["SourceTypeDisplay"] == "ransomleak"

    event.pop("identifiers")
    ungrouped = create_alerts([event], siemplify, tenant_id=747671)[0]
    assert ungrouped.source_grouping_identifier == "ransomleak.critical"
    assert ungrouped.sourceGroupIdentifier == "ransomleak.critical"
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
    monkeypatch.setattr(packager_mod, "AlertInfo", FakeAlertInfo)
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
    assert payload["severity"] == "high"
    assert payload["sa_rule_severity"] == "high"
    alert = create_alerts([event], siemplify, tenant_id=747671)[0]
    assert alert.priority == 80
    assert alert.severity == "high"
    assert alert.sa_rule_severity == "high"
    assert alert.events[0]["severity"] == "high"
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


def test_case_rule_generator_uses_title_or_vendor_only() -> None:
    listing = _by_type("listing")
    assert _finding_title(listing) == listing["data"]["title"]
    assert _case_rule_generator(listing) == (
        f"{VENDOR_NAME}-{listing['data']['title']}"
    )

    leaked = _by_type("leaked_credential")
    assert _finding_title(leaked) == ""
    assert _case_rule_generator(leaked) == VENDOR_NAME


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
    monkeypatch.setattr(packager_mod, "AlertInfo", FakeAlertInfo)

    siemplify = SimpleNamespace(
        context=SimpleNamespace(
            connector_info=SimpleNamespace(environment="Default Environment")
        )
    )
    event = _by_type("listing")
    alerts = create_alerts([event], siemplify, tenant_id=99)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.name == f"Market listing: {event['data']['title']}"
    assert alert.rule_generator == f"{VENDOR_NAME}-{event['data']['title']}"
    assert alert.source_system_url == event["metadata"]["flare_url"]
    assert alert.source_rule_identifier == event["metadata"]["uid"]
    assert alert.alert_metadata == {}
    assert "IngestIndex" not in alert.extensions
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
    monkeypatch.setattr(packager_mod, "AlertInfo", FakeAlertInfo)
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
        "alert_channel_name": "Flare Test Channel",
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
        "alert_channel_name": "Flare Test Channel",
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
    assert event["data"]["sha"] in payload["Commit, kind"]
    assert "sha" not in payload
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
        "alert_channel_name": "Flare Test Channel",
        "alert_channel_type": "jira",
        "search_types": ["blog_post", "bot", "leak"],
        "risks": [2, 3, 4, 5],
    }
    payload = build_event_dict(event, 1, 1, tenant_id=1)

    assert payload["alert_id"] == 437914
    assert payload["alert_name"] == "Regression & Re-Testing"
    assert payload["alert_channel_id"] == 218400
    assert payload["alert_channel_name"] == "Flare Test Channel"
    assert payload["alert_channel_type"] == "jira"
    assert payload["search_types"] == "blog_post, bot, leak"
    assert payload["risks"] == "2, 3, 4, 5"
    assert "_flare_alert_rule" not in payload["details"]


def test_event_type_fields_leaked_credential_labels() -> None:
    event = _by_type("leaked_credential")
    payload = build_event_dict(event, 1, 1, tenant_id=1)

    assert payload["Identity"] == "iman@testbench.qa.flared.io"
    assert payload["Password or hash"] == "cooler-2026-09-30T00:00:00+00:00"
    assert payload["Source"] == "QA Testbench source"
    assert payload["Imported into Flare"] == "2026-09-30T00:00:00Z"
    assert payload["Source ID"] == "2024_qa_testbench"


def test_event_type_fields_listing_combined_and_flags() -> None:
    event = _by_type("listing")
    payload = build_event_dict(event, 1, 1, tenant_id=1)

    assert payload["Description"] == event["data"]["content"]
    assert payload["Classified as"] == "Carding"
    assert payload["Listing type"] == "Guide"
    assert payload["Price"] == "1.0 usd"
    assert payload["Seller"] == "Elan Sel'Sabagno"
    assert payload["Market category"] == "Fraud"
    assert "In stock" not in payload
    assert "Escrow required" not in payload
    assert payload["Listing URL (text)"] == event["data"]["url"]
    assert payload["Ships from"] == "Worldwide"
    assert payload["Ships to"] == "Core world"
    assert payload["Seller ID"] == "Elan Sel'Sabagno"


def test_event_type_fields_service_omits_absent_paths() -> None:
    event = {
        "metadata": {"type": "service", "uid": "service/1", "severity": "low"},
        "data": {
            "ip_address": "198.51.100.7",
            "port": 8443,
            "product": "Apache httpd",
        },
        "event_type": "service",
    }
    payload = build_event_dict(event, 1, 1)

    assert payload["IP address, port"] == "198.51.100.7, 8443"
    assert payload["Product"] == "Apache httpd"
    for absent in (
        "Protocol",
        "Hostname",
        "Network owner, ASN",
        "Country",
        "Service URL (text)",
        "Service response (monospace)",
        "Possible vulnerabilities (CVE, plain text)",
    ):
        assert absent not in payload


def test_event_type_fields_chat_message_forward_condition() -> None:
    event = {
        "metadata": {"type": "chat_message", "uid": "chat/1", "severity": "low"},
        "data": {
            "content": "hello",
            "was_forwarded": False,
            "forward_info": {"forwarded_from_username": "someone"},
            "actor": {"name": "author"},
            "context": {"conversation_name": "room"},
        },
        "event_type": "chat_message",
    }
    payload = build_event_dict(event, 1, 1)
    assert payload["Message"] == "hello"
    assert payload["Forwarded"] == "No"
    assert "Forwarded from" not in payload
    assert payload["Author"] == "author"
    assert payload["Channel or group"] == "room"
    for absent in ("Posted at", "Parent UID", "Author ID", "Conversation ID"):
        assert absent not in payload

    event["data"]["was_forwarded"] = True
    forwarded = build_event_dict(event, 1, 1)
    assert forwarded["Forwarded"] == "Yes"
    assert forwarded["Forwarded from"] == "someone"


def test_event_type_fields_bot_price_combine() -> None:
    event = {
        "metadata": {"type": "bot", "uid": "bot/1", "severity": "medium"},
        "data": {
            "name": "EXAMPLE-BOT-01",
            "price": 10,
            "currency": "USD",
            "url": "http://bot.example/item/1",
            "victim_information": {
                "country_code": "US",
                "os": "Windows 11",
            },
        },
        "event_type": "bot",
    }
    payload = build_event_dict(event, 1, 1)
    assert payload["Listing name"] == "EXAMPLE-BOT-01"
    assert payload["Price"] == "10 USD"
    assert payload["Listing URL (text, not a link)"] == "http://bot.example/item/1"
    assert payload["Country"] == "US"
    assert payload["Operating system"] == "Windows 11"
    for absent in (
        "Malware installed at",
        "Internet provider",
        "Location",
        "Seller ID",
    ):
        assert absent not in payload


def test_driller_omits_created_at_when_path_absent() -> None:
    event = {
        "metadata": {
            "type": "driller",
            "uid": "driller/1",
            "estimated_created_at": "2026-08-14T15:30:59Z",
            "matched_at": "2026-08-14T16:09:56Z",
            "severity": "low",
        },
        "data": {
            "actor": {"id": "flare-davidm", "name": "flare-davidm"},
            "title": "File docs/guides/cookie-monitoring.mdx",
            "repository": "Flared/docs-api",
            "type": "code",
            "sha": "d3cfada4",
            "url": "https://github.com/example",
            "content": "example",
        },
        "event_type": "driller_source_code",
    }
    payload = build_event_dict(event, 1, 1)
    assert payload["Repository"] == "Flared/docs-api"
    assert payload["File or resource"] == "File docs/guides/cookie-monitoring.mdx"
    assert "Created at" not in payload
    assert payload["estimated_created_at"] == "2026-08-14T15:30:59Z"
    assert payload["matched_at"] == "2026-08-14T16:09:56Z"
    assert "collected_timestamp" not in payload
    assert "remediated_at" not in payload

    event["data"]["created_at"] = None
    with_null = build_event_dict(event, 1, 1)
    assert with_null["Created at"] == ""

    event["tenant_metadata"] = {"remediated_at": "2026-11-16T19:12:03.597808Z"}
    remediated = build_event_dict(event, 1, 1)
    assert remediated["status"] == "remediated"
    assert remediated["remediated_at"] == "2026-11-16T19:12:03.597808Z"


def test_event_start_end_times_from_estimated_and_matched() -> None:
    from ..core.AlertPackager import _event_start_end_times

    event = {
        "metadata": {
            "uid": "service/example/1",
            "estimated_created_at": "2024-11-05T05:00:00Z",
            "matched_at": "2024-11-05T05:33:04.656419Z",
            "type": "service",
            "severity": "low",
        },
        "event_type": "service",
        "data": {},
    }
    start_ms, end_ms = _event_start_end_times(event, fallback_time=0)
    payload = build_event_dict(event, start_ms, end_ms)
    assert payload["StartTime"] == start_ms
    assert payload["EndTime"] == end_ms
    assert start_ms < end_ms
    # 2024-11-05T05:00:00Z
    assert start_ms == 1730782800000
    # 2024-11-05T05:33:04.656419Z
    assert end_ms == 1730784784656


def test_event_type_fields_chat_message_from_event_json() -> None:
    """Regression: full Get Event chat_message must fill Conversation fields."""
    event = {
        "event_type": "chat_message",
        "metadata": {"uid": "chat/1", "type": "chat_message", "severity": "medium"},
        "data": {
            "content": "Anyone have fresh logs for example.com?",
            "actor": {"id": "7432892726", "name": "example_actor"},
            "context": {
                "conversation_name": "example-leaks-chat",
                "conversation_id": "end_index",
            },
            "posted_at": "2026-11-15T21:44:00",
            "was_forwarded": True,
            "forward_info": {"forwarded_from_username": "example_source"},
            "parent_context": {"parent_uid": "parent_uid"},
        },
    }
    payload = build_event_dict(event, 1, 1, tenant_id=1)

    assert payload["Message"] == "Anyone have fresh logs for example.com?"
    assert payload["Author"] == "example_actor"
    assert payload["Channel or group"] == "example-leaks-chat"
    assert payload["Posted at"] == "2026-11-15T21:44:00"
    assert payload["Forwarded"] == "Yes"
    assert payload["Forwarded from"] == "example_source"
    assert payload["Parent UID"] == "parent_uid"
    assert payload["Author ID"] == "7432892726"
    assert payload["Conversation ID"] == "end_index"


def test_source_type_ignores_data_type_for_driller() -> None:
    """data.type is resource kind (code), not the event category."""
    from ..core.AlertPackager import _source_type

    event = {
        "event_type": "driller_source_code",
        "metadata": {
            "uid": "driller/driller_github/example",
            "type": "driller",
            "severity": "high",
        },
        "data": {
            "repository": "example-org/example-app",
            "title": "config/settings.py",
            "type": "code",
            "sha": "4e1d0c9",
            "url": "https://github.com/example-org/example-app",
            "actor": {"id": "example", "name": "example"},
        },
    }
    assert _source_type(event) == "driller_source_code"
    payload = build_event_dict(event, 1, 1, tenant_id=1)
    assert payload["Repository"] == "example-org/example-app"
    assert payload["Commit, kind"] == "4e1d0c9, code"
    assert payload["event_type"] == "driller_source_code"


def test_domain_feed_maps_lookalike_labels_first() -> None:
    """Search type domain + Get Event lookalike must emit Flare Labels at top."""
    from ..core.AlertPackager import _source_type

    event = {
        "metadata": {
            "uid": "domain/certstream/scattervolt.com",
            "type": "domain",
            "severity": "info",
            "flare_url": "https://app.flare.io/#/domain/certstream/scattervolt.com",
            "estimated_created_at": "2026-10-03T11:24:21.654000Z",
            "matched_at": "2026-10-03T11:26:12.451721Z",
        },
        "title": None,
        "identifiers": [{"id": 22419757, "name": "scatterholt.com"}],
        "highlights": {},
        "data": {
            "domain": "scattervolt.com",
            "registered_at": "2026-10-31T16:36:00.148000Z",
            "identifier_domains": ["scatterholt.com"],
            "feed": "certstream",
            "cert_data": {"fingerprint": "20:D3:4F:19"},
            "subject": "/CN=scattervolt.com",
            "issuer": "/C=US/CN=WE1/O=Google Trust Services",
        },
        "event_type": "lookalike",
    }
    assert _source_type(event) == "lookalike"
    # Feed-only type still maps through normalize_event_type.
    feed_only = {**event}
    feed_only.pop("event_type")
    assert _source_type(feed_only) == "lookalike"

    payload = build_event_dict(event, 1, 1, tenant_id=747671)
    keys = list(payload.keys())
    assert keys[0] == "Lookalike domain (text, not a link)"
    assert payload["Lookalike domain (text, not a link)"] == "scattervolt.com"
    assert payload["Imitates"] == "scatterholt.com"
    assert payload["Registered at"] == "2026-10-31T16:36:00.148000Z"
    assert payload["Certificate issuer"] == "/C=US/CN=WE1/O=Google Trust Services"
    assert payload["Certificate subject"] == "/CN=scattervolt.com"
    assert payload["Feed"] == "certstream"
    assert "fingerprint" in payload["Certificate data"]
    assert payload["event_type"] == "lookalike"
    assert "exposure_type" not in payload
    assert "event_class_id" not in payload
    assert payload["domain"] == "scatterholt.com"


def test_event_type_fields_stealer_hides_hostname_when_none() -> None:
    event = {
        "metadata": {"type": "stealer_log", "uid": "stealer/1", "severity": "high"},
        "data": {
            "malware_information": {"malware_family": "Lumastealer"},
            "victim_information": {
                "username": "desktop-user",
                "hardware": ["CPU: Example"],
                "ip_address": "203.0.113.24",
            },
        },
        "event_type": "stealer_log",
    }
    payload = build_event_dict(event, 1, 1)
    assert payload["Malware family"] == "Lumastealer"
    assert payload["Device user"] == "desktop-user"
    assert payload["IP address"] == "203.0.113.24"
    assert "Hostname" not in payload

    event["data"]["victim_information"]["hardware"] = ["HOSTNAME: DESKTOP-EXAMPLE"]
    with_host = build_event_dict(event, 1, 1)
    assert with_host["Hostname"] == "DESKTOP-EXAMPLE"
