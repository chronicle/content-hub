"""Unit tests for Vega ↔ SecOps severity sync helpers."""

from __future__ import annotations

from core.constants import SEVERITY_SYNC_TO_SECOPS, SEVERITY_SYNC_TO_VEGA
from core.severity_sync import (
    case_priority_sync_direction,
    is_incident_case_for_priority,
    priority_to_severity,
    severity_sync_direction,
    severity_to_priority,
)


def test_severity_priority_round_trip() -> None:
    assert severity_to_priority("HIGH") == 80
    assert priority_to_severity(80) == "HIGH"
    assert priority_to_severity("High") == "HIGH"
    assert priority_to_severity(-1) is None


def test_direction_skips_when_equal() -> None:
    assert (
        severity_sync_direction(
            vega_severity="HIGH",
            secops_severity="HIGH",
            vega_updated_ms=100,
            secops_updated_ms=200,
        )
        is None
    )


def test_direction_newer_secops_wins() -> None:
    assert (
        severity_sync_direction(
            vega_severity="LOW",
            secops_severity="CRITICAL",
            vega_updated_ms=100,
            secops_updated_ms=200,
        )
        == SEVERITY_SYNC_TO_VEGA
    )


def test_direction_newer_vega_or_tie_wins() -> None:
    assert (
        severity_sync_direction(
            vega_severity="CRITICAL",
            secops_severity="LOW",
            vega_updated_ms=200,
            secops_updated_ms=100,
        )
        == SEVERITY_SYNC_TO_SECOPS
    )
    assert (
        severity_sync_direction(
            vega_severity="CRITICAL",
            secops_severity="LOW",
            vega_updated_ms=100,
            secops_updated_ms=100,
        )
        == SEVERITY_SYNC_TO_SECOPS
    )


def test_related_alert_case_skips_case_priority() -> None:
    assert is_incident_case_for_priority("VINC-1 - phishing") is True
    assert is_incident_case_for_priority("VINC-1 - phishing (related alerts)") is False
    assert is_incident_case_for_priority("batch case (cluster 2)") is False


def test_first_touch_case_priority_always_vega_to_secops() -> None:
    assert (
        case_priority_sync_direction(
            seeded=False,
            bidirectional=True,
            vega_severity="LOW",
            secops_severity="HIGH",
            vega_updated_ms=100,
            secops_updated_ms=999,
        )
        == SEVERITY_SYNC_TO_SECOPS
    )


def test_seeded_bidirectional_allows_secops_to_vega() -> None:
    assert (
        case_priority_sync_direction(
            seeded=True,
            bidirectional=True,
            vega_severity="LOW",
            secops_severity="HIGH",
            vega_updated_ms=100,
            secops_updated_ms=999,
        )
        == SEVERITY_SYNC_TO_VEGA
    )


def test_seeded_severity_stops_when_bidirectional_off() -> None:
    assert (
        case_priority_sync_direction(
            seeded=True,
            bidirectional=False,
            vega_severity="LOW",
            secops_severity="HIGH",
            vega_updated_ms=999,
            secops_updated_ms=100,
        )
        is None
    )
