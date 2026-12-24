"""``Summarize IoC``: one insight per IoC entity from what Enrich IoC, Get Risk Score and Get WHOIS left on it.

No API call and no property write: the summary reads the ``GIB_TI_ioc_`` / ``GIB_TI_score_`` / ``GIB_TI_whois_``
properties already on the entity and writes one insight. It has no parameter and no condition - like the per-action
insights, conditions belong to the playbook. Values it repeats are the properties the actions wrote; it reads no
record body, so no masking question arises. Logs carry counts only, never an entity or a property value.
"""

from __future__ import annotations

from typing import Any

from .enrichment import (
    IOC_KINDS,
    KIND_DOMAIN,
    KIND_HASH,
    KIND_IP,
    KIND_LABELS,
    KIND_URL,
    NO_INTELLIGENCE,
    PREFIX_IOC,
    PREFIX_SCORE,
    PREFIX_WHOIS,
    _unsupported_reason,
    detect,
    kind_of,
    original_identifier,
    skip_words,
)
from .scoring import unsupported_ip_reason
from .transport import RESPONSE_BYTE_CAPS

# (part key, property prefix, the action's name as the analyst sees it)
PARTS: tuple[tuple[str, str, str], ...] = (
    ("ioc", PREFIX_IOC, "Enrich IoC"),
    ("score", PREFIX_SCORE, "Get Risk Score"),
    ("whois", PREFIX_WHOIS, "Get WHOIS"),
)
NAMES = {key: name for key, _, name in PARTS}
# Which actions apply to which IoC kind: WHOIS has no URL or hash form, scoring no hash form.
EXPECTED: dict[str, tuple[str, ...]] = {
    KIND_IP: ("ioc", "score", "whois"),
    KIND_DOMAIN: ("ioc", "score", "whois"),
    KIND_URL: ("ioc", "score"),
    KIND_HASH: ("ioc",),
}
CHECKED = (
    ("ioc", "enriched_at", "Enrich IoC"),
    ("score", "scored_at", "Get Risk Score"),
    ("whois", "checked_at", "WHOIS"),
)
VERDICT_WORDS = {"suspicious": "suspicious", "not_suspicious": "not suspicious", "no_verdict": "no verdict"}
NO_PROPERTIES = "{} IoC entit{} had no Group-IB TI properties (run Enrich IoC, Get Risk Score or Get WHOIS first)"


def _true(value: Any) -> bool:
    return str(value).strip().lower() == "true"


def _int(value: Any) -> int | None:
    text = str(value).strip()
    return int(text) if text.isascii() and text.isdigit() else None


def read_parts(props: dict[str, Any]) -> dict[str, dict[str, Any] | None]:
    """Each action's properties without its prefix, or ``None`` when the action left none."""
    out: dict[str, dict[str, Any] | None] = {}
    for key, prefix, _ in PARTS:
        part = {str(k)[len(prefix) :]: v for k, v in props.items() if str(k).startswith(prefix)}
        out[key] = part or None
    return out


def verdict_of(parts: dict[str, dict[str, Any] | None]) -> str:
    """``suspicious`` when a scored part flagged; ``not_suspicious`` when a part holds a score > 0 and none flagged;
    else ``no_verdict``. Only a part holding an integer score > 0 counts - an unavailable
    score (an error), a value never looked up and a score of 0 ("no data") are not negatives."""
    scored = [parts[key] for key in ("ioc", "score") if parts.get(key) and (_int(parts[key].get("score")) or 0) > 0]
    if any(_true(p.get("is_suspicious")) for p in scored):
        return "suspicious"
    return "not_suspicious" if scored else "no_verdict"


IPV6_NOT_SCORED = "IPv6 addresses are not scored"


def internal_reason(kind: str, value: str) -> str | None:
    """Why no action sends ``value`` to Group-IB (an internal address or host name), in the summary's words; ``None``
    for a public value. The rule is the lookups' own, read off the value - the same for all three actions."""
    lookup = detect(kind, value)
    reason = _unsupported_reason(kind, lookup) if lookup else None
    if not reason or not reason.endswith(NO_INTELLIGENCE):
        return None
    return skip_words(reason, in_message=False)


def _not_looked_up(key: str, part: dict[str, Any] | None, internal: str | None) -> bool:
    """Did the action skip the value? The scored actions say so themselves; Get WHOIS skips an internal value only."""
    if not part:
        return False
    if key == "whois":
        return internal is not None or str(part.get("notes") or "").startswith("not looked up:")
    return str(part.get("looked_up", "")).strip().lower() == "false"


def _scored_line(key: str, part: dict[str, Any], kind: str = "", value: str = "") -> str:
    name = NAMES[key]
    score = _int(part.get("score"))
    if str(part.get("looked_up", "")).strip().lower() == "false":
        lookup = detect(kind, value) if kind == KIND_IP else None
        if key == "score" and lookup and (unsupported_ip_reason(lookup) or "").startswith("IPv6"):
            return f"{name}: not looked up ({IPV6_NOT_SCORED})"
        return f"{name}: not looked up"
    if str(part.get("score_source", "")).strip().lower() == "unavailable":
        return f"{name}: could not score"
    if score == 0:
        return f"{name}: score 0 - no data, no verdict"
    if score is not None:
        band = f" {part['classification']}" if part.get("classification") else ""
        threshold = _int(part.get("threshold"))
        return f"{name} {score}/100{band}" + (f" (threshold {threshold})" if threshold is not None else "")
    if key == "ioc" and str(part.get("found", "")).strip().lower() == "false":
        return f"{name}: not found in ioc/primary"
    if key == "ioc" and _true(part.get("found")):
        return f"{name}: found, no risk score"
    return f"{name}: no risk score"


def _whois_line(part: dict[str, Any]) -> str:
    details: list[str] = []
    ident = ", ".join(str(part[k]) for k in ("asn", "country", "netname") if part.get(k))
    if part.get("provider"):
        ident = f"{ident} ({part['provider']})" if ident else f"provider {part['provider']}"
    if ident:
        details.append(ident)
    if part.get("range"):
        details.append(f"range {part['range']}")
    for name in ("registrar", "created", "updated", "expires"):
        if part.get(name):
            details.append(f"{name} {part[name]}")
    if part.get("name_servers"):
        details.append(f"name servers {part['name_servers']}")
    if _true(part.get("too_large")) and "not asked: inside a range" in str(part.get("notes") or ""):
        # An IP inside a remembered too-large range was not asked at all.
        return "WHOIS: not asked: inside a range whose WHOIS record is too large (more than {} MiB)".format(
            RESPONSE_BYTE_CAPS["utils/graph"] // (1024 * 1024)
        )
    if _true(part.get("too_large")):
        return "WHOIS: " + "; ".join([
            *([", ".join(details)] if details else []),
            "record too large (more than {} MiB): only the part before the history was read".format(
                RESPONSE_BYTE_CAPS["utils/graph"] // (1024 * 1024)
            ),
        ])
    if not details or str(part.get("found", "")).strip().lower() == "false":
        return "WHOIS: no WHOIS record"
    return "WHOIS: " + ", ".join(details)


def summary_text(kind: str, value: str, parts: dict[str, dict[str, Any] | None]) -> tuple[str, str, list[str]]:
    """``(insight text, verdict, not run)`` for one entity whose parts are read."""
    expected = EXPECTED[kind]
    verdict = verdict_of(parts)
    lines = [f"Group-IB TI summary - {KIND_LABELS.get(kind, kind)} {value}"]
    # An internal value: the reason is said once, and the actions that skipped it are named - never as "no record",
    # never with a time of a lookup that was not made.
    internal = internal_reason(kind, value)
    skipped = [key for key in expected if internal and _not_looked_up(key, parts.get(key), internal)]
    scored = [
        _scored_line(key, parts[key], kind, value) for key in ("ioc", "score") if parts.get(key) and key not in skipped
    ]
    said = [*([internal] if skipped else []), *scored]
    lines.append(f"Verdict: {VERDICT_WORDS[verdict]}" + (" - " + "; ".join(said) if said else ""))
    if skipped:
        lines.append("Not looked up for that reason: " + ", ".join(NAMES[key] for key in skipped))
    ioc = parts.get("ioc") or {}
    context = [
        f"{label} {ioc[key]}"
        for label, key in (
            ("malware", "malware"),
            ("threats", "threats"),
            ("threat actors", "threat_actors"),
            ("last seen", "last_seen"),
        )
        if ioc.get(key)
    ]
    if ioc.get("tlp"):
        context.append(str(ioc["tlp"]))
    if ioc.get("collections"):
        context.append(f"seen in {ioc['collections']}")
    if context:
        lines.append("Threat context: " + "; ".join(context))
    if parts.get("whois") and "whois" not in skipped:
        lines.append(_whois_line(parts["whois"]))
    not_run = [key for key in expected if not parts.get(key)]
    if not_run:
        lines.append("Not run: " + ", ".join(NAMES[key] for key in not_run))
    checked = [
        f"{label} {parts[key][field]}"
        for key, field, label in CHECKED
        if parts.get(key) and parts[key].get(field) and not _not_looked_up(key, parts[key], internal)
    ]
    if checked:
        lines.append("Checked: " + "; ".join(checked))
    if ioc.get("portal_link"):
        lines.append(f"Portal: {ioc['portal_link']}")
    return "\n".join(lines), verdict, not_run


def summarize(siemplify: Any, provider_name: str) -> tuple[str, bool, dict[str, Any]]:
    """Write one insight per IoC entity with Group-IB properties; return ``(output message, result value, JSON)``."""
    rows: list[dict[str, Any]] = []
    skipped = 0
    bare = 0
    total = 0
    not_run_counts: dict[str, int] = {}
    for entity in siemplify.target_entities:
        kind = kind_of(entity.entity_type, IOC_KINDS)
        if kind is None:
            skipped += 1
            continue
        total += 1
        props = entity.additional_properties if isinstance(entity.additional_properties, dict) else {}
        parts = read_parts(props)
        if not any(parts[key] for key in EXPECTED[kind]):
            bare += 1  # nothing to summarize - counted in the output message, no insight
            continue
        value = original_identifier(entity)
        text, verdict, not_run = summary_text(kind, value, parts)
        siemplify.add_entity_insight(entity, text, triggered_by=provider_name)
        for key in not_run:
            not_run_counts[key] = not_run_counts.get(key, 0) + 1
        rows.append({
            "entity": value,
            "entity_type": kind,
            "verdict": verdict,
            "parts": {key: parts[key] for key, _, _ in PARTS},
            "not_run": not_run,
            "not_applicable": [key for key, _, _ in PARTS if key not in EXPECTED[kind]],
        })
    siemplify.LOGGER.info(
        "Summarize IoC: {} of {} IoC entities summarized, {} without properties, {} skipped".format(
            len(rows), total, bare, skipped
        )
    )
    suspicious = sum(1 for r in rows if r["verdict"] == "suspicious")
    message = "Summarized {} of {} IoC entities ({} suspicious).".format(len(rows), total, suspicious)
    if bare:
        message += " " + NO_PROPERTIES.format(bare, "y" if bare == 1 else "ies") + "."
    if not_run_counts:
        message += " Not run: " + ", ".join(f"{NAMES[key]} on {n}" for key, n in not_run_counts.items()) + "."
    if skipped:
        message += f" Skipped {skipped} entities that are not IoCs."
    summary = {
        "total": total,
        "summarized": len(rows),
        "without_properties": bare,
        "suspicious": suspicious,
        "skipped": skipped,
    }
    return message, bool(rows), {"entities": rows, "summary": summary}
