"""Helpers for Sync Alerts bulk Vega preload / recent-window discovery."""

from __future__ import annotations

from core.case_insight import should_write_incident_insight
from core.sync_bulk import alert_related_incident_ids, incident_index_keys, ms_to_iso


def test_should_write_incident_insight() -> None:
    assert should_write_incident_insight(100, 0) is True
    assert should_write_incident_insight(100, 100) is False
    assert should_write_incident_insight(101, 100) is True
    assert should_write_incident_insight(0, 50) is False
    # Stale/future watermark (old unix_now pin) must rewrite once.
    assert should_write_incident_insight(100, 999_999_999_999) is True


def test_ms_to_iso_epoch() -> None:
    assert ms_to_iso(0).endswith("Z")
    assert "1970" in ms_to_iso(0)


def test_incident_index_keys_include_aliases() -> None:
    keys = incident_index_keys(
        {
            "id": "uuid-1",
            "vegaUniqueIncidentId": "VINC-1",
            "incidentId": "uuid-1",
        }
    )
    assert "uuid-1" in keys
    assert "VINC-1" in keys


def test_alert_related_incident_ids() -> None:
    ids = alert_related_incident_ids(
        {
            "relatedIncidents": [{"incidentId": "inc-1"}, {"incidentId": "inc-1"}],
            "escalation": {"incident": {"incidentId": "inc-2"}},
        }
    )
    assert ids == ["inc-1", "inc-2"]
