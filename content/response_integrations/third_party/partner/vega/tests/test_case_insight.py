import json
from types import SimpleNamespace

from core.case_insight import (
    build_case_description,
    build_incident_insight,
    extract_incident_id_from_ticket,
    extract_signal_id_from_ticket,
    incident_ids_from_soar_alert,
    normalize_legacy_ticket_id,
)


def test_extract_incident_id_from_ticket() -> None:
    assert extract_incident_id_from_ticket("Vega:incident:abc-123:signal:alert-9") == "abc-123"
    assert extract_incident_id_from_ticket("Vega:incident:abc-123") == "abc-123"
    assert extract_incident_id_from_ticket("other") == ""


def test_extract_signal_id_strips_legacy_test_suffix() -> None:
    ticket = "Vega:incident:inc-1:signal:8d44e145-c448-5d05-9093-efd9599aeafc Test 06"
    assert extract_signal_id_from_ticket(ticket) == "8d44e145-c448-5d05-9093-efd9599aeafc"
    assert extract_signal_id_from_ticket("Vega:incident:inc-1:signal:alert-9:test 10") == "alert-9"
    assert (
        normalize_legacy_ticket_id(ticket)
        == "Vega:incident:inc-1:signal:8d44e145-c448-5d05-9093-efd9599aeafc"
    )


def test_build_case_description_summary_only() -> None:
    text = build_case_description({
        "verdict": "MALICIOUS",
        "verdictReasoning": "AI found phishing",
        "incidentSummary": "Campaign summary",
    })
    assert text == "Campaign summary"
    assert "MALICIOUS" not in text


def test_build_incident_insight_key_value_labels() -> None:
    insight = build_incident_insight(
        {
            "id": "inc-1",
            "vegaUniqueIncidentId": "INC-1",
            "name": "Campaign",
            "severity": "HIGH",
            "verdict": "MALICIOUS",
            "investigationStatus": "NEW",
            "userStatus": "OPEN",
            "incidentSummary": "summary stays on description only",
            "incidentFindings": ["finding one", "finding two"],
            "recommendedActions": [
                {"name": "block", "description": "Block the sender"},
            ],
            "typedAssets": [{"value": "host-1", "type": "hostname"}],
            "typedObservables": [{"value": "1.1.1.1", "type": "ip"}],
            "alertsCount": 312,
            "alerts": [
                {
                    "alertId": "a1",
                    "name": "Phish",
                    "createdAt": "2026-01-01T00:00:00Z",
                }
            ],
            "link": "https://vega.io/incidents/inc-1",
            "comments": [{"text": "should not appear"}],
            "labels": [{"name": "campaign"}],
        },
        signals_in_case=30,
        alert_records=[{"id": "a1", "href": "https://vega.io/alerts/a1"}],
    )
    assert "<strong>Vega Incident ID: </strong>INC-1" in insight
    assert insight.index("Insight Created: </strong>") < insight.index("Vega Incident ID:")
    assert "<strong>Vega Verdict: </strong>MALICIOUS" in insight
    assert "<strong>Vega Signals: </strong>312 total, 30 in case" in insight
    assert "<ol>" in insight
    assert "<li>finding one</li>" in insight
    assert "<li>finding two</li>" in insight
    assert "<ul>" in insight
    assert "<li>block — Block the sender</li>" in insight
    assert "<th>Type</th><th>Value</th>" in insight
    assert "<td>hostname</td><td>host-1</td>" in insight
    assert "<td>ip</td><td>1.1.1.1</td>" in insight
    assert "a1 — Phish" in insight
    assert "https://vega.io/alerts/a1" in insight
    assert "Vega Incident Link" not in insight
    assert "Vega Incident Severity" not in insight
    assert "Incident Summary" not in insight
    assert "Comments" not in insight
    assert "Labels" not in insight
    assert "should not appear" not in insight
    assert "campaign" not in insight
    assert "Open in Vega:" in insight
    assert "https://vega.io/incidents/inc-1" in insight
    assert not insight.strip().startswith("{")


def test_build_incident_insight_empty_shows_na() -> None:
    insight = build_incident_insight(
        {
            "id": "inc-empty",
            "incidentFindings": [],
            "recommendedActions": [],
            "typedAssets": {},
            "typedObservables": "",
            "alerts": [],
        },
        signals_in_case=0,
    )
    assert "<strong>Incident Findings: </strong>NA<br/>" in insight
    assert "<strong>Recommended Actions: </strong>NA<br/>" in insight
    assert "<strong>Typed Assets: </strong>NA<br/>" in insight
    assert "<strong>Typed Observables: </strong>NA<br/>" in insight
    assert "<strong>Top Signals: </strong>NA<br/>" in insight
    assert "Labels" not in insight


def test_build_incident_insight_skips_missing_signal_href() -> None:
    insight = build_incident_insight(
        {
            "id": "inc-1",
            "alerts": [{"alertId": "a1", "name": "Phish", "createdAt": "2026-01-01T00:00:00Z"}],
        },
        signals_in_case=1,
    )
    assert "a1 — Phish" in insight
    assert "<a href=" not in insight.split("Top Signals:")[1].split("Typed Assets:")[0]


def test_incident_ids_from_soar_alert_parses_json_props() -> None:
    alert = SimpleNamespace(
        ticket_id=None,
        display_id=None,
        identifier=None,
        device_vendor="Vega",
        device_product="Vega",
        additional_properties=json.dumps({
            "vega_incident_id": "inc-42",
            "SourceGroupingIdentifier": "Vega:incident:inc-42",
        }),
    )
    assert incident_ids_from_soar_alert(alert) == ["inc-42"]


def test_incident_ids_from_soar_alert_reads_alert_group_identifier() -> None:
    # SecOps AlertCard exposes connector source_grouping_identifier here.
    alert = SimpleNamespace(
        ticket_id=None,
        display_id=None,
        identifier="soar-guid-not-vega",
        alert_group_identifier="Vega:incident:inc-99",
        source_grouping_identifier=None,
        device_vendor="Vega",
        device_product="Vega",
        additional_properties=None,
    )
    assert incident_ids_from_soar_alert(alert) == ["inc-99"]
