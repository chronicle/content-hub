"""Case tags ↔ Vega incident labels: pure diff against the last synced label set."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .constants import SYNC_ALERTS_TAG, VEGA_VERDICT_TAG_PREFIX


def is_syncable_label(name: str) -> bool:
    """Skip the integration tag, verdict tags, and names either side rejects (SecOps < 2, Vega > 100 chars)."""
    key = str(name or "").strip().casefold()
    return (
        2 <= len(key) <= 100
        and key != SYNC_ALERTS_TAG.casefold()
        and not key.startswith(VEGA_VERDICT_TAG_PREFIX.casefold())
    )


def _by_key(names: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in names or []:
        text = str(name or "").strip()
        if is_syncable_label(text):
            out.setdefault(text.casefold(), text)
    return out


@dataclass
class LabelSyncPlan:
    add_to_secops: list[str] = field(default_factory=list)
    remove_from_secops: list[str] = field(default_factory=list)
    add_to_vega: list[str] = field(default_factory=list)
    remove_from_vega: list[str] = field(default_factory=list)
    # Label names both sides hold once every step succeeds.
    synced: list[str] = field(default_factory=list)


def plan_label_sync(
    vega_labels: list[str],
    secops_tags: list[str],
    baseline: list[str] | None,
) -> LabelSyncPlan:
    """Diff both sides against the last synced set.

    ``baseline=None`` is first touch: union both sides, never remove.
    Otherwise a name missing on one side but in the baseline was removed there.
    """
    vega = _by_key(vega_labels)
    secops = _by_key(secops_tags)
    base = _by_key(baseline)
    first_touch = baseline is None
    plan = LabelSyncPlan()
    for key, name in vega.items():
        if key in secops:
            continue
        if not first_touch and key in base:
            plan.remove_from_vega.append(name)
        else:
            plan.add_to_secops.append(name)
    for key, name in secops.items():
        if key in vega:
            continue
        if not first_touch and key in base:
            plan.remove_from_secops.append(name)
        else:
            plan.add_to_vega.append(name)
    removed = {name.casefold() for name in plan.remove_from_secops + plan.remove_from_vega}
    plan.synced = [name for key, name in {**secops, **vega}.items() if key not in removed]
    return plan


def next_baseline(plan: LabelSyncPlan, previous: list[str] | None, failed: list[str]) -> list[str]:
    """Synced set, with failed names kept as they were so the next run retries them."""
    before = set(_by_key(previous))
    failed_keys = {str(name).strip().casefold() for name in failed or []}
    result = {name.casefold(): name for name in plan.synced if name.casefold() not in failed_keys}
    for name in failed or []:
        key = str(name).strip().casefold()
        if key in before:
            result.setdefault(key, str(name).strip())
    return list(result.values())


def parse_baseline(raw: object) -> list[str] | None:
    """Stored JSON list of names; None when never synced (first touch)."""
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return [str(item) for item in value] if isinstance(value, list) else None
