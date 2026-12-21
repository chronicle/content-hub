"""Decide which side of a Vega incident and its SecOps case changed, field by field.

The job remembers, on the case, the value each side had when the field was
last in sync. A side that differs from what was remembered is the side that
changed, so a change travels one way and an untouched field is never written.
Comparing the two records' last-update times cannot do this: both times move
for changes that have nothing to do with the field, and for the job's own
writes.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from .checkpoint import signal_key
from .constants import SYNCED_COMMENT_MEMORY

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

TO_SECOPS = "to_secops"
TO_VEGA = "to_vega"
STATE_VERSION = 1


def decide(
    vega: Any,
    secops: Any,
    baseline: SingleJson | None,
    *,
    two_way: bool,
    adopt: bool = False,
    secops_set_before_first_sync: bool = False,
) -> str | None:
    """Return the direction to write, or None when nothing has to be written.

    ``baseline`` is ``{"v": ..., "s": ...}`` from the last sync, or None on
    the first touch of a case. On the first touch Vega fills the new case,
    with two exceptions. A case that an earlier version of the integration
    already maintained (``adopt``) keeps both sides as they are. And a value
    an analyst or a playbook set on the case before the job first saw it
    (``secops_set_before_first_sync``) is a decision like any later one.
    """
    if vega == secops:
        return None
    if baseline is None:
        if adopt:
            return None
        if secops_set_before_first_sync:
            return TO_VEGA if two_way else None
        return TO_SECOPS
    vega_changed = vega != baseline.get("v")
    secops_changed = secops != baseline.get("s")
    if vega_changed and secops_changed:
        return TO_VEGA if two_way else TO_SECOPS
    if vega_changed:
        return TO_SECOPS
    if secops_changed:
        return TO_VEGA if two_way else None
    return None


class CaseSyncState:
    """The job's memory for one case, stored as JSON in the case's context."""

    def __init__(self, raw: SingleJson | None = None) -> None:
        data = raw if isinstance(raw, dict) else {}
        self.is_new = not data
        self.incident_id: str = str(data.get("incident") or "")
        self.fields: dict[str, SingleJson] = {
            str(key): value for key, value in dict(data.get("fields") or {}).items() if isinstance(value, dict)
        }
        self.signals: dict[str, SingleJson] = {
            str(key): value for key, value in dict(data.get("signals") or {}).items() if isinstance(value, dict)
        }
        # What the job last did about the case's priority: the priority the case had then (``set``), the Vega
        # verdict and severity it rested on (``basis``), how many priority changes others had made by then
        # (``n``), and whether one of them now decides (``hold``).
        self.priority: SingleJson = dict(data.get("priority") or {}) if isinstance(data.get("priority"), dict) else {}
        self.custom_fields: str = str(data.get("custom") or "")
        self.alert_count: int = int(data.get("alerts") or 0)
        self.merge_wait_since: int = int(data.get("merge_wait") or 0)
        # True from the first touch of a case an earlier version maintained until that first sync has finished.
        self.adopting: bool = bool(data.get("adopting"))
        # True for a state that a case merge wrote before the case itself was ever synced.
        self.unseen: bool = bool(data.get("unseen"))
        # A closed case seen for the first time waits one run, so that the open cases of its incident are known.
        self.waited: bool = bool(data.get("waited"))
        # True for a closed case that holds single alerts of an incident whose own case is another one.
        self.detached: bool = bool(data.get("detached"))
        self.title: str = str(data.get("title") or "")
        # The Vega incident name the title was built from; '' when the name is one someone else gave the case.
        self.title_name: str = str(data.get("title_name") or "")
        self.title_incident: str = str(data.get("title_incident") or "")
        # Entities of Vega's investigation already added, and late signals the case was told it does not hold.
        self.entities: list[str] = [str(item) for item in data.get("entities") or []]
        # Short keys; whole ids from an older saved state are shortened.
        self.left_out: list[str] = [signal_key(str(item)) for item in data.get("left_out") or []]
        # 0 until the job has noted which signals were outside the case when it opened; 2 once the incident
        # has more signals outside the case than a case remembers.
        self.left_out_base: int = int(data.get("left_out_base") or 0)
        self.description: str = str(data.get("description") or "")
        self.insight: str = str(data.get("insight") or "")
        self.tags: list[str] = [str(item) for item in data.get("tags") or []]
        self.to_case: list[str] = [str(item) for item in data.get("to_case") or []]
        self.to_vega: list[str] = [str(item) for item in data.get("to_vega") or []]
        self.merged_incidents: list[str] = [str(item) for item in data.get("merged") or []]
        # Incidents whose own case was merged into this one and that still have to be merged in Vega.
        self.absorbed: list[str] = [str(item) for item in data.get("absorbed") or []]
        # Incidents whose case is part of this one and that stay separate incidents in Vega, and the ones of
        # them the case has not been told about yet.
        self.separate: list[str] = [str(item) for item in data.get("separate") or []]
        self.notices: list[str] = [str(item) for item in data.get("notices") or []]
        # Other cases of the same incident that SecOps does not merge into this one: together they hold more
        # alerts than SecOps groups into one case.
        self.apart: list[str] = [str(item) for item in data.get("apart") or []]
        self.vega_notices: list[str] = [str(item) for item in data.get("vega_notices") or []]

    @classmethod
    def loads(cls, text: Any) -> CaseSyncState:
        if not text:
            return cls()
        try:
            return cls(json.loads(text) if isinstance(text, str) else text)
        except (TypeError, ValueError):
            return cls()

    def dumps(self) -> str:
        return json.dumps(
            {
                "v": STATE_VERSION,
                "incident": self.incident_id,
                "fields": self.fields,
                "signals": self.signals,
                "priority": self.priority,
                "custom": self.custom_fields,
                "alerts": self.alert_count,
                "merge_wait": self.merge_wait_since,
                "adopting": self.adopting,
                "unseen": self.unseen,
                "waited": self.waited,
                "detached": self.detached,
                "title": self.title,
                "title_name": self.title_name,
                "title_incident": self.title_incident,
                "entities": self.entities[-200:],
                "left_out": self.left_out,
                "left_out_base": self.left_out_base,
                "description": self.description,
                "insight": self.insight,
                "tags": self.tags,
                "to_case": self.to_case[-SYNCED_COMMENT_MEMORY:],
                "to_vega": self.to_vega[-SYNCED_COMMENT_MEMORY:],
                "merged": self.merged_incidents,
                "absorbed": self.absorbed,
                "separate": self.separate,
                "notices": self.notices,
                "apart": self.apart,
                "vega_notices": self.vega_notices,
            },
            separators=(",", ":"),
        )

    def take_tags_of(self, other: CaseSyncState) -> None:
        """The tags of a case merged into this one came with it: the label tags stay the job's to remove, and
        none of them is copied to this case's incident as a new label."""
        self.tags.extend(name for name in other.tags if name not in self.tags)
        mine = self.fields.get("tags")
        if mine is not None:
            theirs = other.fields.get("tags") or {}
            carried = [name.casefold() for name in other.tags]
            mine["s"] = sorted({*mine.get("s", []), *theirs.get("s", []), *carried})
            mine["v"] = sorted({*mine.get("v", []), *theirs.get("v", []), *carried})

    def baseline(self, field: str) -> SingleJson | None:
        return self.fields.get(field)

    def record(self, field: str, vega: Any, secops: Any) -> None:
        self.fields[field] = {"v": vega, "s": secops}
