from __future__ import annotations

from elliot_by_vision.core.assessment import Coverage, TriageResult, assess, insight_html, parse_triage_response
from elliot_by_vision.core.intel import IpFacts, read_ip_profile
from elliot_by_vision.tests.common import C2_IP, RESOLVER_IP, fixture


def _c2() -> IpFacts:
    return read_ip_profile(C2_IP, fixture("ip_c2.json"))


def test_contract_is_enforced() -> None:
    assert parse_triage_response({"verdict": "True Positive", "confidence": "high", "explanation": "x"}).ok
    assert not parse_triage_response({"verdict": "Benign", "confidence": "high", "explanation": "x"}).ok
    assert not parse_triage_response({"verdict": "True Positive", "confidence": "high", "explanation": ""}).ok


def test_nothing_to_assess() -> None:
    result = assess(TriageResult(ok=False, note="off"), [], [], Coverage())

    assert result.verdict == "Nothing to assess"
    assert result.state == "skipped"


def test_failed_lookups_are_not_reported_as_clean() -> None:
    coverage = Coverage(attempted=2, succeeded=0, failed=2, errors=["x: 502", "y: 502"])

    result = assess(TriageResult(ok=False), [], [], coverage)

    assert result.verdict == "Intelligence unavailable"
    assert result.state == "failed"
    assert "Vision: Assessment failed" in result.tags


def test_partial_coverage_is_stated() -> None:
    coverage = Coverage(attempted=2, succeeded=1, failed=1, errors=["y: 502"])

    result = assess(TriageResult(ok=False), [_c2()], [], coverage)

    assert result.state == "partial"
    assert result.verdict == "High risk"


def test_clean_resolver_has_no_signals() -> None:
    resolver = read_ip_profile(RESOLVER_IP, fixture("ip_resolver.json"))

    result = assess(TriageResult(ok=False), [resolver], [], Coverage(attempted=1, succeeded=1))

    assert result.verdict != "High risk"
    assert not result.conflict


def test_insight_escapes_html() -> None:
    ip = _c2()
    ip.owner = "<script>alert(1)</script>"
    triage = TriageResult(ok=True, verdict="True Positive", confidence="high", explanation="<b>x</b>")

    html = insight_html(assess(triage, [ip], [], Coverage(attempted=1, succeeded=1)), "d", "2026-12-08 12:00", 1)

    assert "<script>" not in html
    assert "&lt;b&gt;x&lt;/b&gt;" in html
