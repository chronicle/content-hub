"""Map a SecOps case closure to a Vega verdict and back."""

from __future__ import annotations

import json
from typing import NamedTuple

from .constants import (
    COMMENT_PREFIX_SECOPS,
    STATUS_CLOSE_ROOT_CAUSE,
    STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE,
    STATUS_CLOSE_ROOT_CAUSE_UNKNOWN,
)

# SecOps close reason → Vega verdict. The analyst who closes a case as one of these has classified the incident.
# Maintenance is not in it: a case closed for a test, a rule under construction or housekeeping says nothing
# about whether the activity was malicious, so the incident is resolved and keeps the verdict it has.
_SECOPS_CLOSE_REASON_TO_VEGA: dict[str, str] = {
    "MALICIOUS": "MALICIOUS",
    "NOT MALICIOUS": "BENIGN",
    "NOTMALICIOUS": "BENIGN",
    "INCONCLUSIVE": "INCONCLUSIVE",
}

# SecOps has one close reason for a true positive, Vega has two verdicts for one.
_VERDICTS_A_CLOSE_KEEPS: dict[str, frozenset[str]] = {"MALICIOUS": frozenset({"MALICIOUS", "SUSPICIOUS"})}

_VEGA_VERDICTS = frozenset({"MALICIOUS", "SUSPICIOUS", "BENIGN", "INCONCLUSIVE"})

# The close reasons as the SecOps close dialog spells them.
_SECOPS_CLOSE_REASON_WORDS: dict[str, str] = {
    "MALICIOUS": "Malicious",
    "NOT MALICIOUS": "Not malicious",
    "NOTMALICIOUS": "Not malicious",
    "MAINTENANCE": "Maintenance",
    "INCONCLUSIVE": "Inconclusive",
}

# Vega verdict → SecOps close reason (editable via Sync Cases job JSON param).
# API close_case expects NotMalicious (no space), not "Not Malicious".
_DEFAULT_VEGA_VERDICT_TO_SECOPS: dict[str, str] = {
    "MALICIOUS": "Malicious",
    "BENIGN": "NotMalicious",
    "*": "Inconclusive",
}

# Canonical values accepted by soar close_case / sync_product_status_to_case.
_SECOPS_CLOSE_REASON_CANON: dict[str, str] = {
    "MALICIOUS": "Malicious",
    "NOT MALICIOUS": "NotMalicious",
    "NOTMALICIOUS": "NotMalicious",
    "MAINTENANCE": "Maintenance",
    "INCONCLUSIVE": "Inconclusive",
}

_SECOPS_ROOT_CAUSE_BY_REASON: dict[str, str] = {
    "Malicious": STATUS_CLOSE_ROOT_CAUSE_UNKNOWN,
    "NotMalicious": STATUS_CLOSE_ROOT_CAUSE_UNKNOWN,
    "Maintenance": STATUS_CLOSE_ROOT_CAUSE,
    "Inconclusive": STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE,
}


def normalize_secops_close_reason(value: str | None) -> str:
    return " ".join(str(value or "").strip().upper().replace("_", " ").split())


def normalize_vega_verdict(value: str | None) -> str:
    return " ".join(str(value or "").strip().upper().replace("_", " ").split())


def canonicalize_secops_close_reason(value: str | None) -> str | None:
    """Return a platform close-reason label, or None if unknown."""
    key = normalize_secops_close_reason(value)
    if not key:
        return None
    return _SECOPS_CLOSE_REASON_CANON.get(key)


def default_vega_close_reason_mapping() -> dict[str, str]:
    return dict(_DEFAULT_VEGA_VERDICT_TO_SECOPS)


def parse_vega_close_reason_mapping(raw: str | None) -> tuple[dict[str, str], str | None]:
    """Parse job JSON into verdict→reason map. On error, return defaults + message."""
    defaults = default_vega_close_reason_mapping()
    text = str(raw or "").strip()
    if not text:
        return defaults, None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return defaults, f"invalid JSON ({exc})"
    if not isinstance(data, dict):
        return defaults, "must be a JSON object"
    parsed: dict[str, str] = {}
    for key, value in data.items():
        verdict_key = "*" if str(key).strip() == "*" else normalize_vega_verdict(str(key))
        reason = str(value or "").strip()
        if not verdict_key or not reason:
            continue
        parsed[verdict_key] = reason
    if not parsed:
        return defaults, "empty mapping"
    parsed.setdefault("*", defaults["*"])
    return parsed, None


def secops_root_cause_for_reason(reason: str) -> str:
    """Root cause must match the close reason or SecOps rejects the close."""
    canon = canonicalize_secops_close_reason(reason) or "Inconclusive"
    return _SECOPS_ROOT_CAUSE_BY_REASON.get(canon, STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE)


def map_vega_verdict_to_secops_close(
    verdict: str | None,
    mapping: dict[str, str] | None = None,
) -> tuple[str, str]:
    """Return ``(secops_reason, root_cause)`` for closing from a Vega verdict."""
    table = mapping if mapping is not None else default_vega_close_reason_mapping()
    key = normalize_vega_verdict(verdict)
    raw_reason = ""
    if key:
        raw_reason = str(table.get(key) or "").strip()
    if not raw_reason:
        raw_reason = str(table.get("*") or "").strip() or "Inconclusive"
    reason = canonicalize_secops_close_reason(raw_reason) or "Inconclusive"
    return reason, secops_root_cause_for_reason(reason)


class ClosureVerdict(NamedTuple):
    """The verdict a close sends to Vega, and the analyst's words that go with it."""

    value: str
    reasoning: str
    changes: bool

    def as_input(self) -> dict[str, str]:
        return {"value": self.value, "reasoning": self.reasoning} if self.reasoning else {"value": self.value}


def closure_verdict(
    *, reason: str | None, root_cause: str = "", comment: str = "", current: str | None = None
) -> ClosureVerdict | None:
    """What closing a case as ``reason`` says about the verdict of its incident, or None when it says nothing.

    The verdict changes only when the close disagrees with the one the incident has. The reasoning is sent
    only when the analyst wrote a closing comment: Vega learns from a reasoning, and a close without a
    comment gives it nothing of the analyst's to learn from.
    """
    target = _SECOPS_CLOSE_REASON_TO_VEGA.get(normalize_secops_close_reason(reason))
    if not target:
        return None
    held = str(current or "").strip().upper()
    reasoning = (
        secops_closure_summary(reason=str(reason or ""), root_cause=root_cause, comment=comment)
        if str(comment or "").strip()
        else ""
    )
    if held not in _VERDICTS_A_CLOSE_KEEPS.get(target, {target}):
        return ClosureVerdict(target, reasoning, changes=True)
    if not reasoning or held not in _VEGA_VERDICTS:
        return None
    # Vega's API takes the reason of a resolution as the reasoning of the verdict the incident keeps.
    return ClosureVerdict(held, reasoning, changes=False)


def secops_closure_summary(*, reason: str = "", root_cause: str = "", comment: str = "") -> str:
    """How the analyst closed the case, in their words.

    ``Closed in Google SecOps as Not malicious (Legit action): <comment>``.

    It becomes the verdict reasoning in Vega, so it states what the analyst
    chose and wrote and adds no conclusion of its own.
    """
    words = _SECOPS_CLOSE_REASON_WORDS.get(normalize_secops_close_reason(reason), str(reason or "").strip())
    text = "Closed in Google SecOps" + (f" as {words}" if words else "")
    if str(root_cause or "").strip():
        text += f" ({str(root_cause).strip()})"
    note = " ".join(str(comment or "").split())
    return f"{text}: {note}" if note else f"{text}."


def closure_comment_for_vega(*, reason: str = "", root_cause: str = "", comment: str = "") -> str:
    """The Vega incident comment that records how the SecOps case was closed."""
    return f"{COMMENT_PREFIX_SECOPS} " + secops_closure_summary(reason=reason, root_cause=root_cause, comment=comment)
