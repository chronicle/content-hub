"""Combines Elliot's verdict with the Vision facts on a case: the assessment, its tags, comment and insight."""

from __future__ import annotations

import html
import urllib.parse
from dataclasses import dataclass, field

from TIPCommon.types import SingleJson

from .constants import (
    CONFIDENCES,
    ELLIOT_BUTTON_STYLE,
    ELLIOT_DETECTION_URL,
    HIGH_RISK_COLOUR,
    NEUTRAL_VERDICT_COLOUR,
    PILL_STYLE,
    TAG_MAX_LENGTH,
    TAG_PREFIX,
    VERDICT_COLOURS,
    VERDICTS,
)
from .intel import DomainFacts, IpFacts

EXPLANATION_MAX_CHARS = 2500
COMMENT_EXPLANATION_CHARS = 900

STATE_SKIPPED = "skipped"
STATE_FAILED = "failed"
STATE_PARTIAL = "partial"
STATE_COMPLETE = "complete"


@dataclass(slots=True)
class TriageResult:
    """Elliot's answer for one case, or why there is none."""

    ok: bool
    verdict: str = ""
    confidence: str = ""
    explanation: str = ""
    note: str = ""


@dataclass(slots=True)
class Coverage:
    """How many infrastructure lookups were attempted, succeeded, failed or left out by the cap."""

    attempted: int = 0
    succeeded: int = 0
    failed: int = 0
    omitted_by_cap: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def state(self) -> str:
        """skipped, failed, partial or complete."""
        if self.attempted == 0 and self.omitted_by_cap == 0:
            return STATE_SKIPPED
        if self.succeeded == 0:
            return STATE_FAILED
        if self.failed or self.omitted_by_cap:
            return STATE_PARTIAL
        return STATE_COMPLETE


@dataclass(slots=True)
class Assessment:
    """The combined verdict, tags and wording the action writes to the case."""

    state: str
    verdict: str
    headline: str
    next_step: str
    disposition: str
    conflict: bool
    tags: list[str]
    triage: TriageResult
    ips: list[IpFacts]
    domains: list[DomainFacts]
    coverage: Coverage
    omitted_sentence: str = ""


def parse_triage_response(body: SingleJson) -> TriageResult:
    """Read Elliot's response; anything outside the verdict/confidence/explanation contract is not trusted."""
    verdict = str(body.get("verdict") or "").strip()
    confidence = str(body.get("confidence") or "").strip().lower()
    explanation = str(body.get("explanation") or "").strip()
    if verdict not in VERDICTS or confidence not in CONFIDENCES or not explanation:
        return TriageResult(ok=False, note="response outside the contract (verdict, confidence or explanation)")
    return TriageResult(
        ok=True, verdict=verdict, confidence=confidence, explanation=explanation[:EXPLANATION_MAX_CHARS]
    )


def assess(
    triage: TriageResult,
    ips: list[IpFacts],
    domain_facts: list[DomainFacts],
    coverage: Coverage,
    previous_verdict_tag: str = "",
) -> Assessment:
    """Combine Elliot's verdict with the infrastructure evidence into one assessment."""
    high = any(i.high for i in ips) or any(d.high for d in domain_facts)
    suspicious = any(i.suspicious for i in ips) or any(d.suspicious for d in domain_facts)
    tor = any(i.tor for i in ips)
    explicit = any(i.explicit for i in ips)
    relay = any(i.relay for i in ips)
    state = coverage.state

    if state == STATE_SKIPPED:
        verdict = "Nothing to assess"
    elif state == STATE_FAILED:
        verdict = "Intelligence unavailable"
    elif high:
        verdict = "High risk"
    elif suspicious or tor or explicit:
        verdict = "Suspicious"
    elif relay:
        verdict = "Relay context"
    else:
        verdict = "No signals"

    conflict = triage.ok and triage.verdict == "False Positive" and (high or suspicious or tor or explicit)
    headline = _headline(state, high, suspicious, tor, explicit, relay)
    next_step = _next_step(high, suspicious or tor or explicit, relay)
    disposition = _disposition(triage, verdict, conflict, previous_verdict_tag)
    tags = _tags(triage, state, verdict, conflict, ips, domain_facts, previous_verdict_tag)
    return Assessment(
        state=state,
        verdict=verdict,
        headline=headline,
        next_step=next_step,
        disposition=disposition,
        conflict=conflict,
        tags=tags,
        triage=triage,
        ips=ips,
        domains=domain_facts,
        coverage=coverage,
    )


def _headline(state: str, high: bool, suspicious: bool, tor: bool, explicit: bool, relay: bool) -> str:
    if state == STATE_SKIPPED:
        return (
            "No public IP or domain entity on this case; Vision looked nothing up. "
            "The verdict rests on the case context only."
        )
    if state == STATE_FAILED:
        return (
            "Every Vision lookup failed, so nothing can be said about these entities from intelligence; "
            "unavailable is not clean."
        )
    if high:
        return "High-risk infrastructure identified on this case; validate whether the observed activity is malicious."
    if tor:
        return "A Tor exit node is involved; Tor is a risk signal, not relay context. Review the activity itself."
    if explicit:
        return (
            "Risk evidence is on record for an entity whose aggregate rating is not HIGH; "
            "treat the evidence as authoritative and review."
        )
    if suspicious and relay:
        return (
            "Suspicious context on anonymizing infrastructure; the apparent source location is weak evidence, "
            "and the activity itself needs review."
        )
    if suspicious:
        return "Suspicious context on record; review the evidence below."
    if relay:
        return (
            "Relay / VPN context weakens the location evidence: the apparent location is the exit of an "
            "anonymizing service, not necessarily the user. A location-based alert alone is not evidence of compromise."
        )
    return "No risk signals on record for the entities looked up."


def _next_step(high: bool, suspicious: bool, relay: bool) -> str:
    if high:
        return "Check for successful connections, lateral movement and other alerts on the same assets before closing."
    if suspicious:
        return (
            "Review the flagged evidence against your own telemetry (sessions, sign-ins, device) "
            "before any disposition."
        )
    if relay:
        return (
            "Confirm device continuity, authentication strength (MFA) and that no other alerts involve the same "
            "account; relay context alone is not a disposition."
        )
    return "Proceed with normal triage; Vision has no contradicting evidence."


def _disposition(triage: TriageResult, verdict: str, conflict: bool, previous_verdict_tag: str) -> str:
    infra = verdict.lower()
    if conflict:
        return (
            "Investigate: Elliot reads this as a false positive, but Vision holds risk evidence on the "
            "infrastructure; neither overrides the other."
        )
    if triage.ok:
        conf = triage.confidence
        if triage.verdict == "True Positive":
            return (
                f"Act on it: Elliot calls this a true positive ({conf} confidence) and the infrastructure is {infra}."
            )
        if triage.verdict == "False Positive":
            return (
                f"Review candidate, not cleared: Elliot calls this a false positive ({conf} confidence) "
                f"and the infrastructure is {infra}."
            )
        return f"Validate before deciding: Elliot needs review ({conf} confidence) and the infrastructure is {infra}."
    stale = ""
    if previous_verdict_tag:
        stale = (
            " (the triage service did not answer); the earlier verdict is kept as stale context, not as a current "
            f"verdict: {previous_verdict_tag.removeprefix(TAG_PREFIX)}"
        )
    return f"Infrastructure {infra}; Elliot verdict not available for this run{stale}."


def verdict_tag_text(verdict: str, confidence: str) -> str:
    """The case tag for an Elliot verdict, such as "Vision: True positive (high)"."""
    return f"{TAG_PREFIX}{verdict[:1].upper()}{verdict[1:].lower()} ({confidence.lower()})"


def is_verdict_tag(tag: str) -> bool:
    """Whether a case tag is an Elliot verdict tag, such as "Vision: True positive (high)"."""
    lowered = tag.lower()
    return any(lowered.startswith(f"{TAG_PREFIX}{v}".lower()) for v in VERDICTS)


def _tags(
    triage: TriageResult,
    state: str,
    verdict: str,
    conflict: bool,
    ips: list[IpFacts],
    domain_facts: list[DomainFacts],
    previous_verdict_tag: str,
) -> list[str]:
    tags: list[str] = []
    if triage.ok:
        tags.append(verdict_tag_text(triage.verdict, triage.confidence))
    elif state == STATE_SKIPPED:
        tags.append(f"{TAG_PREFIX}Nothing to assess")
    elif previous_verdict_tag:
        tags.append(previous_verdict_tag.removesuffix(" · stale") + " · stale")
    else:
        tags.append(f"{TAG_PREFIX}Elliot unavailable")

    ranked = {t for i in ips for t in i.class_tags} | {t for d in domain_facts for t in d.class_tags}
    tags.extend(t for _, t in sorted(r for r in ranked if r[0] != 9)[:2])

    if conflict:
        tags.append(f"{TAG_PREFIX}Conflict: Elliot vs evidence")
    elif state == STATE_FAILED:
        tags.append(f"{TAG_PREFIX}Assessment failed")
    elif verdict == "Intelligence unavailable":
        tags.append(f"{TAG_PREFIX}Intelligence unavailable")
    return [t for t in dict.fromkeys(tags) if t and len(t) < TAG_MAX_LENGTH]


# ----------------------------------------------------------------- rendering


def elliot_link(detection: str) -> str:
    """Link to the detection in Elliot."""
    return ELLIOT_DETECTION_URL + urllib.parse.quote(detection, safe="")


def comment_text(assessment: Assessment, detection: str, assessed_at: str, number: int) -> str:
    """The plain-text case comment for one assessment."""
    triage = assessment.triage
    if triage.ok:
        explanation = _trim_sentence(triage.explanation, COMMENT_EXPLANATION_CHARS)
        lines = [f"Elliot: {triage.verdict} ({triage.confidence} confidence)", explanation]
    else:
        lines = [f"Vision: {assessment.verdict}", assessment.headline]
    lines.append(f"Infrastructure: {assessment.verdict}. {assessment.disposition}")
    for ip in assessment.ips:
        lines.append(f"- {ip.value}: {ip.risk}; {_ip_class(ip)}; {ip.owner or 'owner unknown'}; {ip.role or 'no role'}")
    for domain in assessment.domains:
        lines.append(f"- {domain.value}: {domain.risk}; {', '.join(domain.tags[:6]) or 'no tags'}")
    lines.append(f"Next: {assessment.next_step}")
    lines.append(f"Open in Elliot: {elliot_link(detection)}")
    lines.append(_footer(assessment, assessed_at, number))
    return "\n".join(line for line in lines if line)


def insight_html(assessment: Assessment, detection: str, assessed_at: str, number: int) -> str:
    """The case insight for one assessment, with every value HTML-escaped."""
    esc = html.escape
    triage = assessment.triage
    if triage.ok:
        colour = VERDICT_COLOURS.get(triage.verdict, NEUTRAL_VERDICT_COLOUR)
        title = (
            f'<b>Elliot</b> &middot; <span style="{PILL_STYLE.format(colour)}">{esc(triage.verdict)}</span>'
            f" &middot; {esc(triage.confidence)} confidence"
        )
        body = esc(_trim_sentence(triage.explanation, COMMENT_EXPLANATION_CHARS))
    else:
        title = f"<b>Vision</b> &middot; <b>{esc(assessment.verdict)}</b>"
        body = esc(assessment.headline)
    rows = "".join(
        _row(
            ip.value,
            _ip_class(ip),
            ip.risk,
            f"{esc(ip.owner or 'owner unknown')} &middot; {esc(ip.role or 'no role')}"
            f" &middot; {esc(ip.behaviour_line)}",
        )
        for ip in assessment.ips
    ) + "".join(
        _row(
            d.value,
            "High-risk domain" if d.high else "Domain",
            d.risk,
            f"{esc(', '.join(d.tags[:6]) or 'no tags')} &middot; DGA "
            f"{'-' if d.dga_score is None else f'{d.dga_score:.2f}'} &middot; {d.a_records} A records, "
            f"{d.certificates} certificates",
        )
        for d in assessment.domains
    )
    table = (
        '<table style="width:100%;border-collapse:collapse;margin:8px 0"><tr>'
        + "".join(
            f'<th style="text-align:left;padding:4px 6px;border:1px solid #8886">{h}</th>'
            for h in ("Entity", "Class", "Risk", "Details")
        )
        + f"</tr>{rows}</table>"
        if rows
        else ""
    )
    link = esc(elliot_link(detection), quote=True)
    return (
        f'<p style="margin:0 0 8px">{title}</p><p style="margin:0 0 8px">{body}</p>'
        f'<p style="margin:0 0 8px"><b>Infrastructure</b> {esc(assessment.verdict)}. {esc(assessment.disposition)}</p>'
        f"{table}"
        f'<p style="margin:0 0 8px"><b>Next</b> {esc(assessment.next_step)}</p>'
        f'<p style="margin:0 0 8px"><a href="{link}" target="_blank" rel="noopener noreferrer" '
        f'style="{ELLIOT_BUTTON_STYLE}">Open in Elliot</a></p>'
        f'<p style="margin:0;font-size:12px;opacity:.75"><i>{esc(_footer(assessment, assessed_at, number))}</i></p>'
    )


def _row(entity: str, klass: str, risk: str, details_html: str) -> str:
    cell = 'style="vertical-align:top;padding:4px 6px;border:1px solid #8886;word-break:break-word"'
    esc = html.escape
    risk_html = (
        f'<span style="{PILL_STYLE.format(HIGH_RISK_COLOUR)}">{esc(risk)}</span>' if risk == "HIGH" else esc(risk)
    )
    return (
        f"<tr><td {cell}><b>{esc(entity)}</b></td><td {cell}>{esc(klass)}</td><td {cell}>{risk_html}</td>"
        f"<td {cell}>{details_html}</td></tr>"
    )


def _ip_class(ip: IpFacts) -> str:
    ranked = sorted(t for t in ip.class_tags if t[0] != 9)
    return ranked[0][1].removeprefix(TAG_PREFIX) if ranked else "No class"


def _footer(assessment: Assessment, assessed_at: str, number: int) -> str:
    coverage = assessment.coverage
    parts = [f"Re-assessed {assessed_at} UTC, assessment {number}" if number > 1 else f"Assessed {assessed_at} UTC"]
    if coverage.state == STATE_PARTIAL:
        parts.append(f"{coverage.succeeded} of {coverage.attempted} entities assessed (partial)")
    if coverage.omitted_by_cap:
        parts.append(f"{coverage.omitted_by_cap} beyond the entity cap")
    if coverage.errors:
        parts.append("lookups failed: " + "; ".join(coverage.errors)[:200])
    if assessment.triage.note:
        parts.append(f"Elliot triage unavailable ({assessment.triage.note})")
    if assessment.omitted_sentence:
        parts.append(assessment.omitted_sentence)
    return " · ".join(parts)


def _trim_sentence(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit].rfind(". ")
    return text[: cut + 1] if cut > 200 else text[:limit]
