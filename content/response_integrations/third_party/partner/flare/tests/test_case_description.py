"""Unit tests for Flare case description builders and Flare-case detection."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from ..core.AlertPackager import _title, build_event_dict
from ..core.case_description import (
    alert_card_product_values,
    alert_rule_generators,
    build_case_description,
    build_grouped_description,
    build_ungrouped_description,
    case_has_flare_rule_generator,
    flatten_event_card_fields,
    has_known_non_flare_product,
    is_flare_case,
    is_flare_case_by_fields,
    is_flare_rule_generator,
    is_grouped_case,
    matches_integration_name,
    matches_vendor_product_fields,
    merge_fields_for_grouped,
    parse_details_event,
    product_ids_from_flare_case,
    product_ids_from_flare_case_by_fields,
)
from ..core.constants import INTEGRATION_NAME, PRODUCT_NAME, VENDOR_NAME
from ..core.event_type_field_mapping import map_event_type_fields

MOCKS = Path(__file__).parent / "mocks" / "packaging_events.json"


def _samples() -> list[dict]:
    return json.loads(MOCKS.read_text())


def _by_type(event_type: str) -> dict:
    for event in _samples():
        if event.get("event_type") == event_type:
            return event
    raise AssertionError(f"missing sample for {event_type}")


def test_is_flare_prefers_device_vendor_product_over_missing_tags() -> None:
    case = SimpleNamespace(
        alerts=[
            SimpleNamespace(
                device_vendor="Flare",
                device_product="Flare",
                rule_generator="Flare-Exposed service",
                identifier="Flare:service/1",
                ticket_id="1:service/1",
            )
        ],
        tags=[],
        products=[],
        id_=149130,
    )
    assert is_flare_case(case) is True
    assert product_ids_from_flare_case(case) == ["1:service/1"]


def test_is_flare_falls_back_to_tags_when_vendor_missing() -> None:
    case = SimpleNamespace(
        alerts=[
            SimpleNamespace(
                device_vendor=None,
                device_product=None,
                rule_generator="other",
                identifier="x",
                ticket_id="t",
            )
        ],
        tags=[{"displayName": VENDOR_NAME}],
        products=[],
        id_=1,
    )
    assert is_flare_case(case) is True


def test_is_flare_false_for_unrelated_case() -> None:
    case = SimpleNamespace(
        alerts=[
            SimpleNamespace(
                device_vendor="OtherProduct",
                device_product="OtherProduct",
                rule_generator="other",
                identifier="a",
                ticket_id="t",
            )
        ],
        tags=["malware"],
        products=["OtherProduct"],
        id_=2,
    )
    assert is_flare_case(case) is False
    assert product_ids_from_flare_case(case) == []


def test_field_match_prefers_integration_name_on_products() -> None:
    case = SimpleNamespace(
        alerts=[
            SimpleNamespace(
                device_vendor=None,
                device_product=None,
                identifier="Flare:uid-1",
                ticket_id="t1",
            )
        ],
        tags=[],
        products=[INTEGRATION_NAME],
        source=None,
        id_=10,
    )
    assert matches_integration_name(case) is True
    assert is_flare_case_by_fields(case) is True
    assert product_ids_from_flare_case_by_fields(case) == ["t1"]


def test_field_match_falls_back_to_device_vendor_product() -> None:
    # Packager sets device_vendor/device_product from VENDOR_NAME/PRODUCT_NAME.
    # INTEGRATION_NAME is currently also "Flare", so product fields also satisfy
    # the integration-name check — either step accepts the case.
    case = SimpleNamespace(
        alerts=[
            SimpleNamespace(
                device_vendor=VENDOR_NAME,
                device_product=PRODUCT_NAME,
                identifier="Flare:uid-2",
                ticket_id="t2",
            )
        ],
        tags=[],
        products=[],
        source=None,
        id_=11,
    )
    assert matches_vendor_product_fields(case) is True
    assert is_flare_case_by_fields(case) is True
    assert product_ids_from_flare_case_by_fields(case) == ["t2"]


def test_field_match_alert_product_from_event_fields() -> None:
    """Playbook trigger [Alert.Product]=Flare comes from event field groups."""
    alert = {
        "identifier": "abc",
        "ticketId": "t-product",
        "deviceProduct": None,
        "deviceVendor": None,
        "securityEventCards": [
            {
                "fields": [
                    {
                        "groupName": "Default",
                        "items": [
                            {
                                "originalName": "Product",
                                "name": "Product",
                                "value": "Flare",
                            }
                        ],
                    }
                ]
            }
        ],
    }
    case = {"id": 20, "alerts": [alert], "products": [], "tags": []}
    assert is_flare_case_by_fields(case) is True
    assert product_ids_from_flare_case_by_fields(case) == ["t-product"]


def test_known_non_flare_product_skips_without_events() -> None:
    case = SimpleNamespace(
        alerts=[
            SimpleNamespace(
                device_vendor="OtherProduct",
                device_product="OtherProduct",
                identifier="v1",
                ticket_id="tv",
            )
        ],
        tags=[],
        products=["OtherProduct"],
        id_=30,
    )
    assert alert_card_product_values(case) == ["OtherProduct"]
    assert has_known_non_flare_product(case) is True
    assert is_flare_case_by_fields(case) is False


def test_flare_rule_generator_prefix_match() -> None:
    assert is_flare_rule_generator("Flare-Exposed service-1") is True
    assert is_flare_rule_generator("Flare-2") is True
    assert is_flare_rule_generator("OtherProduct Rule") is False
    assert is_flare_rule_generator("") is False

    flare_case = SimpleNamespace(
        alerts=[
            SimpleNamespace(
                rule_generator="Flare-leaked credential-1",
                device_vendor=None,
                device_product=None,
            )
        ],
        id_=40,
    )
    other_case = SimpleNamespace(
        alerts=[
            SimpleNamespace(
                rule_generator="OtherProduct Sync",
                device_product="OtherProduct",
            )
        ],
        id_=41,
    )
    assert alert_rule_generators(flare_case) == ["Flare-leaked credential-1"]
    assert case_has_flare_rule_generator(flare_case) is True
    assert case_has_flare_rule_generator(other_case) is False


def test_field_match_rejects_unrelated_without_tags() -> None:
    case = SimpleNamespace(
        alerts=[
            SimpleNamespace(
                device_vendor="Other",
                device_product="Other",
                identifier="x",
                ticket_id="t3",
            )
        ],
        tags=[],
        products=["OtherProduct"],
        id_=12,
    )
    assert is_flare_case_by_fields(case) is False
    assert product_ids_from_flare_case_by_fields(case) == []


def test_is_grouped_uses_alert_count() -> None:
    ungrouped = SimpleNamespace(alerts=[SimpleNamespace()], alert_count=1)
    grouped = SimpleNamespace(alerts=[SimpleNamespace(), SimpleNamespace()], alert_count=2)
    assert is_grouped_case(ungrouped) is False
    assert is_grouped_case(grouped) is True
    assert is_grouped_case(SimpleNamespace(case_detail=grouped)) is True


def test_ungrouped_description_uses_md_title_and_labels() -> None:
    event = _by_type("leaked_credential")
    payload = build_event_dict(event, 1, 1, tenant_id=1)
    description = build_ungrouped_description(payload)
    expected_title = _title(event)
    assert description.startswith(expected_title + "\n")
    for label in map_event_type_fields(event):
        assert f"{label}:" in description
    # Packaged flare_uid / flare_url are scaffolding — not forced into the MD text.
    assert "Flare UID:" not in description
    assert "Flare URL:" not in description


def test_ungrouped_description_keeps_mapping_parent_uid_for_chat_message() -> None:
    event = {
        "metadata": {
            "uid": (
                "chat_message/telegram_bot/1/2/"
                "dffbead1012788103af2d7eac549ced449fe7c3c"
            ),
            "type": "chat_message",
            "severity": "low",
            "flare_url": (
                "https://app.flare.io/#/chat_message/telegram_bot/1/2/"
                "dffbead1012788103af2d7eac549ced449fe7c3c"
            ),
        },
        "event_type": "chat_message",
        "data": {
            "content": "Anyone have fresh logs?",
            "actor": {"name": "example_actor"},
            "context": {"conversation_name": "example-leaks-chat"},
            "posted_at": "2026-11-15T21:44:00Z",
            "was_forwarded": False,
            "parent_context": {"parent_uid": "parent/event/uid"},
        },
    }
    payload = build_event_dict(event, 1, 1, tenant_id=1)
    description = build_ungrouped_description(payload)
    assert "Parent UID: parent/event/uid" in description
    assert "Flare UID:" not in description
    assert "Flare URL:" not in description
    assert payload.get("flare_uid") not in description.split("Parent UID:")[0]


def test_grouped_description_layout_with_fetch_via_alerts() -> None:
    fields = {
        "DestinationHostName": "testbench.qa.flared.io",
        "identifier_name": "testbench",
        "identifier_id": "23077811",
        "severity": "low",
        "event_type": "service",
        "alert_id": "alert-1",
        "alert_name": "Exposed services",
        "alert_channel_id": "ch-1",
        "alert_channel_name": "Email",
        "alert_channel_type": "email",
        "search_types": "service",
        "risks": "low",
    }
    text = build_grouped_description(3, fields)
    assert "This case groups" not in text
    assert text.startswith("Monitored Identifier: testbench.qa.flared.io\n")
    assert "Event Type:\nservice" in text
    assert "Fetch Via Alerts: enabled at ingest" in text
    assert "Alert Rules (set on Flare):" in text
    assert "Alert ID: alert-1" in text
    assert "Alert Count: 3" in text
    assert "Search Types: service" in text


def test_grouped_description_omits_alert_rules_without_fetch_via_alerts() -> None:
    fields = {
        "DestinationHostName": "testbench.qa.flared.io",
        "identifier_name": "testbench",
        "identifier_id": "23077811",
        "severity": "low",
        "event_type": "service",
    }
    text = build_grouped_description(3, fields)
    assert "Fetch Via Alerts:" not in text
    assert "Alert Rules (set on Flare):" not in text
    assert "Alert ID:" not in text
    assert "Search Types:" not in text
    assert "Alert Count: 3" in text
    assert "Event Type:\nservice" in text


def test_grouped_description_merges_alert_rules_across_events() -> None:
    first = {
        "DestinationHostName": "testbench.qa.flared.io",
        "identifier_name": "testbench",
        "identifier_id": "23077811",
        "severity": "high",
        "event_type": "service",
        "alert_id": "alert-1",
        "alert_name": "Exposed services",
        "alert_channel_id": "ch-1",
        "alert_channel_name": "Email",
        "alert_channel_type": "email",
        "search_types": "service",
        "risks": "high",
    }
    second = {
        "DestinationHostName": "testbench.qa.flared.io",
        "event_type": "service",
        "alert_id": "alert-2",
        "alert_name": "Critical services",
        "alert_channel_id": "ch-2",
        "alert_channel_name": "Slack",
        "alert_channel_type": "slack",
        "search_types": "service, domain",
        "risks": "critical",
    }
    merged = merge_fields_for_grouped([first, second])
    text = build_case_description(
        grouped=True,
        alert_count=25,
        event_fields=[first, second],
    )
    assert merged["alert_id"] == "alert-1, alert-2"
    assert "Alert Count: 25" in text
    assert "Fetch Via Alerts: enabled at ingest" in text
    assert "Alert ID: alert-1, alert-2" in text
    assert "Alert Name: Exposed services, Critical services" in text
    assert "Alert Channel Name: Email, Slack" in text
    assert "Search Types: service, domain" in text


def test_build_case_description_switches_on_grouped_flag() -> None:
    event = _by_type("listing")
    payload = build_event_dict(event, 1, 1, tenant_id=1)
    ungrouped = build_case_description(
        grouped=False,
        alert_count=1,
        event_fields=[payload],
    )
    grouped = build_case_description(
        grouped=True,
        alert_count=2,
        event_fields=[payload],
    )
    assert ungrouped.startswith(_title(event))
    assert "This case groups" not in grouped
    assert "Alert Count: 2" in grouped
    assert grouped.startswith("Monitored Identifier:")
    assert "Fetch Via Alerts:" not in grouped
    assert "Alert Rules (set on Flare):" not in grouped


def test_flatten_event_card_fields_and_parse_details() -> None:
    event = _by_type("listing")
    payload = build_event_dict(event, 1, 1, tenant_id=1)
    card = {
        "fields": [
            {
                "groupName": "Default",
                "items": [
                    {"originalName": "details", "name": "details", "value": payload["details"]},
                    {
                        "originalName": "flare_uid",
                        "name": "flare_uid",
                        "value": payload["flare_uid"],
                    },
                    {"originalName": "name", "name": "name", "value": payload["name"]},
                ],
            }
        ]
    }
    flat = flatten_event_card_fields(card)
    assert flat["flare_uid"] == payload["flare_uid"]
    parsed = parse_details_event(flat)
    assert isinstance(parsed, dict)
    assert parsed.get("event_type") == "listing" or parsed.get("metadata", {}).get("type") == "listing"
