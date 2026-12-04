"""Unit tests for Flare case description builders and Flare-case detection."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from ..core.AlertPackager import _title, build_event_dict
from ..core.case_description import (
    build_case_description,
    build_grouped_description,
    build_ungrouped_description,
    flatten_event_card_fields,
    is_flare_case,
    is_grouped_case,
    parse_details_event,
    product_ids_from_flare_case,
)
from ..core.constants import VENDOR_NAME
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
                device_vendor="Carbon Black",
                device_product="CB",
                rule_generator="cb",
                identifier="a",
                ticket_id="t",
            )
        ],
        tags=["malware"],
        products=["Carbon Black"],
        id_=2,
    )
    assert is_flare_case(case) is False
    assert product_ids_from_flare_case(case) == []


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
    assert "Flare UID:" in description or payload.get("flare_uid") in description


def test_grouped_description_matches_playbook_layout() -> None:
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
    assert "This case groups 3 Flare alerts" in text
    assert "Monitored Identifier: testbench.qa.flared.io" in text
    assert "Category:\nservice" in text
    assert "Alert ID: alert-1" in text
    assert "Alert Count: 3" in text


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
    assert "This case groups 2 Flare alerts" in grouped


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
