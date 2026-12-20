from __future__ import annotations

import json

from elliot_by_vision.core.constants import TRIAGE_BUDGET_CHARS
from elliot_by_vision.core.snapshot import build_snapshot, fingerprint, infrastructure, material_change, url_host
from elliot_by_vision.tests.common import C2_IP
from elliot_by_vision.tests.core.cases import ANALYST_EMAIL, entity, vision_case


def test_identities_are_masked_everywhere() -> None:
    payload, _ = build_snapshot(vision_case(), [])

    text = json.dumps(payload).lower()
    assert ANALYST_EMAIL not in text
    assert "identity-1" in text
    assert C2_IP in text, "infrastructure values are not masked"


def test_small_case_is_sent_whole() -> None:
    payload, omitted = build_snapshot(vision_case(events=3), [])

    assert payload["truncated"] is False
    assert not omitted.any()


def test_large_case_stays_within_budget_and_reports_what_was_left_out() -> None:
    payload, omitted = build_snapshot(vision_case(events=1000), [])

    assert len(json.dumps(payload, ensure_ascii=False)) <= TRIAGE_BUDGET_CHARS
    assert payload["truncated"] is True
    assert omitted.events > 0
    assert "event" in omitted.sentence()


def test_gate_ignores_repeat_alerts_with_the_same_infrastructure() -> None:
    before = fingerprint(vision_case(events=2))
    after = fingerprint(vision_case(events=9))

    assert material_change(before, after) == []


def test_gate_fires_on_new_public_ip_or_higher_severity() -> None:
    before = fingerprint(vision_case())

    assert material_change(before, fingerprint(vision_case(extra_entities=[entity("45.95.147.1", "ADDRESS")])))
    assert material_change(before, fingerprint(vision_case(severity=100)))
    assert material_change(None, before) == ["first assessment"]


def test_internal_addresses_do_not_trigger_the_gate() -> None:
    before = fingerprint(vision_case())
    after = fingerprint(vision_case(extra_entities=[entity("10.9.9.9", "ADDRESS", internal=True)]))

    assert material_change(before, after) == []


def test_url_host() -> None:
    assert url_host("https://user@login.example.com:8443/a?b=c") == "login.example.com"
    assert url_host("https://example.com#section") == "example.com"
    assert url_host("login.example.com/path") == "login.example.com"
    assert url_host("http://[2001:db8::1]:8080/") == "2001:db8::1"


def test_alert_events_name_the_flagged_indicators() -> None:
    # A DNS detection: the connector makes no domain entity, but the events carry the rule outcome and the question.
    case = vision_case(events=0)
    case.alerts[0]["events"] = [
        {
            "event_network_dns_questions_1_name": "0--0.gq",
            "detection_outcomes_vision_domain": "0--0.gq, Second.Example.",
            "detection_outcomes_vision_ip": "89.106.83.214, 10.0.0.4",
            "event_principal_hostname": "vision-test-target",
        }
    ]
    ips, names = infrastructure(case)
    assert C2_IP in ips and "89.106.83.214" in ips
    assert "10.0.0.4" not in ips
    assert names[-2:] == ["0--0.gq", "second.example"]
    assert "vision-test-target" not in names
    assert "0--0.gq" in fingerprint(case)["entities"]
