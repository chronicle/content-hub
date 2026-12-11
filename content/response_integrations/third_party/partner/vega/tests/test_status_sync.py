"""Unit tests for Sync Alerts case ↔ Vega incident status helpers."""

from core.constants import (
    COMMENT_PREFIX_SECOPS,
    SEVERITY_SYNC_TO_SECOPS,
    SEVERITY_SYNC_TO_VEGA,
    STATUS_CLOSE_ROOT_CAUSE,
    STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE,
    STATUS_CLOSE_ROOT_CAUSE_UNKNOWN,
    SYNC_RESOLVED_STATUS,
)
from core.status_sync import (
    format_secops_closure_for_vega,
    map_secops_close_reason_to_vega,
    map_vega_verdict_to_secops_close,
    normalize_vega_user_status,
    parse_vega_close_reason_mapping,
    secops_status_to_vega_user_status,
    should_suppress_vega_to_secops_close,
    status_sync_direction,
    vega_user_status_means_closed,
    vega_user_status_means_open,
)


def test_normalize_and_open_closed_mapping() -> None:
    assert normalize_vega_user_status("in_review") == "IN REVIEW"
    assert vega_user_status_means_open("IN REVIEW")
    assert vega_user_status_means_open("ON_HOLD")
    assert vega_user_status_means_open("OPEN")
    assert vega_user_status_means_closed("RESOLVED")
    assert not vega_user_status_means_open("RESOLVED")
    assert secops_status_to_vega_user_status(case_closed=True) == SYNC_RESOLVED_STATUS
    assert secops_status_to_vega_user_status(case_closed=False) == "OPEN"


def test_status_sync_skips_lookback_and_checkbox_off() -> None:
    # Stale vs watermark (Max Hours Backwards / last_run) → no sync.
    assert (
        status_sync_direction(
            bidirectional=True,
            vega_closed=True,
            secops_closed=False,
            vega_updated_ms=100,
            secops_updated_ms=50,
            last_run_ms=200,
        )
        is None
    )
    # Checkbox off → no sync even when fresh.
    assert (
        status_sync_direction(
            bidirectional=False,
            vega_closed=True,
            secops_closed=False,
            vega_updated_ms=300,
            secops_updated_ms=50,
            last_run_ms=200,
        )
        is None
    )


def test_suppress_vega_to_secops_close_echo() -> None:
    assert should_suppress_vega_to_secops_close(closed_from_secops=True) is True
    assert should_suppress_vega_to_secops_close(closed_from_secops=False) is False


def test_map_secops_close_reason_to_vega() -> None:
    assert map_secops_close_reason_to_vega("Malicious") == (
        "MALICIOUS",
        "True positive, remediated",
    )
    assert map_secops_close_reason_to_vega("Not Malicious") == (
        "BENIGN",
        "False positive, benign",
    )
    assert map_secops_close_reason_to_vega("NotMalicious") == (
        "BENIGN",
        "False positive, benign",
    )
    assert map_secops_close_reason_to_vega("Maintenance") == (
        "BENIGN",
        "False positive, benign",
    )
    assert map_secops_close_reason_to_vega("Inconclusive") == (
        "INCONCLUSIVE",
        "Insufficient data",
    )
    assert map_secops_close_reason_to_vega("Other") is None
    assert map_secops_close_reason_to_vega("") is None


def test_map_vega_verdict_to_secops_close_defaults() -> None:
    assert map_vega_verdict_to_secops_close("MALICIOUS") == (
        "Malicious",
        STATUS_CLOSE_ROOT_CAUSE_UNKNOWN,
    )
    assert map_vega_verdict_to_secops_close("BENIGN") == (
        "NotMalicious",
        STATUS_CLOSE_ROOT_CAUSE_UNKNOWN,
    )
    assert map_vega_verdict_to_secops_close("SUSPICIOUS") == (
        "Inconclusive",
        STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE,
    )
    assert map_vega_verdict_to_secops_close("") == (
        "Inconclusive",
        STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE,
    )
    # Spaced label from job JSON still closes as NotMalicious + Unknown.
    assert map_vega_verdict_to_secops_close(
        "BENIGN",
        {"BENIGN": "Not Malicious", "*": "Inconclusive"},
    ) == ("NotMalicious", STATUS_CLOSE_ROOT_CAUSE_UNKNOWN)
    assert map_vega_verdict_to_secops_close("bogus", {"BOGUS": "Nope", "*": "Malicious"}) == (
        "Inconclusive",
        STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE,
    )


def test_parse_vega_close_reason_mapping() -> None:
    ok, err = parse_vega_close_reason_mapping(
        '{"MALICIOUS":"Malicious","BENIGN":"NotMalicious","*":"Inconclusive"}'
    )
    assert err is None
    assert ok["MALICIOUS"] == "Malicious"
    assert ok["*"] == "Inconclusive"

    fallback, bad = parse_vega_close_reason_mapping("{not json")
    assert bad is not None
    assert fallback["BENIGN"] == "NotMalicious"
    assert fallback["*"] == "Inconclusive"

    custom, custom_err = parse_vega_close_reason_mapping('{"SUSPICIOUS":"Maintenance"}')
    assert custom_err is None
    assert custom["SUSPICIOUS"] == "Maintenance"
    assert custom["*"] == "Inconclusive"
    assert map_vega_verdict_to_secops_close("SUSPICIOUS", custom) == (
        "Maintenance",
        STATUS_CLOSE_ROOT_CAUSE,
    )


def test_format_secops_closure_for_vega() -> None:
    body = format_secops_closure_for_vega(
        reason="Malicious",
        root_cause="Phishing",
        comment="done",
    )
    assert body.startswith(COMMENT_PREFIX_SECOPS)
    assert "Reason: Malicious" in body
    assert "Root cause: Phishing" in body
    assert "Comment: done" in body
    assert format_secops_closure_for_vega() == f"{COMMENT_PREFIX_SECOPS} Case closed in SecOps"


def test_status_sync_direction_after_watermark() -> None:
    assert (
        status_sync_direction(
            bidirectional=True,
            vega_closed=True,
            secops_closed=False,
            vega_updated_ms=300,
            secops_updated_ms=50,
            last_run_ms=200,
        )
        == SEVERITY_SYNC_TO_SECOPS
    )
    assert (
        status_sync_direction(
            bidirectional=True,
            vega_closed=False,
            secops_closed=True,
            vega_updated_ms=50,
            secops_updated_ms=300,
            last_run_ms=200,
        )
        == SEVERITY_SYNC_TO_VEGA
    )
    assert (
        status_sync_direction(
            bidirectional=True,
            vega_closed=True,
            secops_closed=True,
            vega_updated_ms=300,
            secops_updated_ms=400,
            last_run_ms=200,
        )
        is None
    )


def test_status_sync_direction_initial_seed() -> None:
    # Unseeded RESOLVED Vega incident closes SecOps case even when stale and checkbox off.
    assert (
        status_sync_direction(
            seeded=False,
            bidirectional=False,
            vega_closed=True,
            secops_closed=False,
            vega_updated_ms=50,
            secops_updated_ms=500,
            last_run_ms=200,
        )
        == SEVERITY_SYNC_TO_SECOPS
    )
    # Unseeded OPEN Vega incident never pushes SecOps closed → Vega on first touch.
    assert (
        status_sync_direction(
            seeded=False,
            bidirectional=True,
            vega_closed=False,
            secops_closed=True,
            vega_updated_ms=50,
            secops_updated_ms=500,
            last_run_ms=200,
        )
        is None
    )
    # Unseeded already-aligned states are a no-op.
    assert (
        status_sync_direction(
            seeded=False,
            bidirectional=True,
            vega_closed=True,
            secops_closed=True,
            vega_updated_ms=50,
            secops_updated_ms=500,
            last_run_ms=200,
        )
        is None
    )
