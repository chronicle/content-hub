"""What the connector remembers between runs: where it reads from and which signals it already sent."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from .constants import (
    CHECKPOINT_FORGOTTEN_MAX,
    CHECKPOINT_MAX_CHARS,
    CHECKPOINT_MAX_INCIDENTS,
    CHECKPOINT_VERSION,
    LEGACY_STATE_KEEP_DAYS,
)
from .feed import FeedPosition
from .mapping import is_graphql_alert_id
from .utils import parse_iso_timestamp, time_order, to_iso

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

_KEY_CHARS = 10
# Characters one incident and one signal take in the saved JSON, quotes and separators included.
_ENTRY_CHARS = 90
# What version 1.0 saved besides its id list. It is kept untouched for a rollback: without it 1.0 reads its
# related signals again and sends them a second time.
_LEGACY_KEPT_KEYS = ("related_backfill",)
_SIGNAL_CHARS = _KEY_CHARS + 4
_LEGACY_INCIDENT_PREFIX = "incident:"
# Entries at the start of an earlier version's id list that tell where its memory began.
_LEGACY_FLOOR_SAMPLE = 20
# Version 1.0 kept the newest 5,000 ids. A list close to that size has been cut at the front.
_LEGACY_LIST_FULL = 4500
_LEGACY_LIST_MAX = 5000
_PAIRS_FROM_BATCH_VERSION = 6


_IN_EARLIER_CASE = 2


# A saved value that SecOps hands back damaged is read as if it were not there: one bad field must not keep the
# connector from starting on every run.
def _strings(value: object) -> list[str]:
    return [str(item) for item in value] if isinstance(value, list) else []


def _object(value: object) -> SingleJson:
    return value if isinstance(value, dict) else {}


def _whole_number(value: object, default: int = 0) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return default


def signal_key(alert_id: str) -> str:
    """Short, stable key for one signal inside one incident.

    Vega ids start with their creation time, so the tail is the part that
    tells two signals of one incident apart.
    """
    text = str(alert_id or "").strip()
    if is_graphql_alert_id(text):
        return text.replace("-", "")[-_KEY_CHARS:].lower()
    return text


def _is_time_ordered(identifier: str) -> bool:
    """True for a UUID version 7, whose text order is its creation order."""
    return is_graphql_alert_id(identifier) and identifier[14:15] == "7"


class ConnectorState:
    """Feed position plus, per incident, the signals already handed to SecOps."""

    def __init__(self) -> None:
        self.position: FeedPosition | None = None
        self.origin_from: str = ""
        self.incidents: dict[str, SingleJson] = {}
        self.failures: dict[str, int] = {}
        # Up to which creation time the incidents held for their investigation were looked through, and under
        # which filters (see IngestionPipeline._overdue_investigations).
        self.hold_through: str = ""
        self.hold_filters: str = ""
        # Incidents dropped from ``incidents`` to save space, newest last, and the latest change time among them.
        self.forgotten: list[str] = []
        self.evicted_through: str = ""
        # What an earlier version left behind (see _load_legacy).
        self.legacy_signals: list[str] = []
        self.legacy_floor: str = ""
        self.legacy_through: str = ""
        self.legacy_cut = False
        self.legacy_ids: list[str] = []
        self.legacy_kept: SingleJson = {}
        self._forgotten_set: set[str] = set()
        # Set once a saved state is loaded: from then on new entries are also noted for a rollback.
        self._rollback_ready = False
        self._legacy_pairs = False
        self._legacy_set: set[str] = set()

    @classmethod
    def load(cls, raw: SingleJson | None) -> ConnectorState:
        state = cls()
        if not isinstance(raw, dict) or not raw:
            return state
        # Only this version's format has a version number, so one that cannot be read is still this format.
        if _whole_number(raw.get("v"), CHECKPOINT_VERSION) < CHECKPOINT_VERSION:
            state._load_legacy(raw)
        else:
            state._load_current(raw)
            state._merge_rollback(raw)
        if state.legacy_ids:
            state._legacy_set = set(state.legacy_ids)
            # A signal is listed by its own id, as version 1.0 did, or as "<incident id>:<signal id>".
            # A list that names incidents only is told apart by the batch version each of them saved.
            saved = _object(state.legacy_kept.get("related_backfill"))
            newer_batches = _whole_number(saved.get("batch_version")) >= _PAIRS_FROM_BATCH_VERSION
            has_bare = any(":" not in key for key in state.legacy_ids)
            has_pair = any(":" in key and not key.startswith(_LEGACY_INCIDENT_PREFIX) for key in state.legacy_ids)
            state._legacy_pairs = has_pair or (newer_batches and not has_bare)
            state._rollback_ready = True
        return state

    def _load_current(self, raw: SingleJson) -> None:
        state = self
        state.position = FeedPosition.from_json(raw.get("position"))
        state.origin_from = str(raw.get("origin_from") or "")
        state.evicted_through = str(raw.get("evicted_through") or "")
        hold = _object(raw.get("hold"))
        state.hold_through, state.hold_filters = str(hold.get("t") or ""), str(hold.get("f") or "")
        state.forgotten = _strings(raw.get("forgotten"))
        state._forgotten_set = set(state.forgotten)
        state.legacy_signals = _strings(raw.get("legacy_signals"))
        state.legacy_floor = str(raw.get("legacy_floor") or "")
        state.legacy_through = str(raw.get("legacy_through") or "")
        state.legacy_cut = bool(raw.get("legacy_cut"))
        state.legacy_ids = _strings(raw.get("ingested_ids"))
        state.legacy_kept = {key: raw[key] for key in _LEGACY_KEPT_KEYS if key in raw}
        for incident_id, entry in _object(raw.get("incidents")).items():
            if isinstance(entry, dict):
                state.incidents[str(incident_id)] = {
                    "s": _strings(entry.get("s")),
                    "t": str(entry.get("t") or ""),
                    **({"g": str(entry["g"])} if entry.get("g") else {}),
                    **({"h": str(entry["h"])} if entry.get("h") else {}),
                    **({"m": _strings(entry["m"])} if entry.get("m") else {}),
                    **({"l": _whole_number(entry["l"], 1)} if entry.get("l") else {}),
                    **({"n": int(entry["n"])} if isinstance(entry.get("n"), int) else {}),
                }
        for incident_id, count in _object(raw.get("failures")).items():
            try:
                state.failures[str(incident_id)] = int(count)
            except (TypeError, ValueError):
                continue

    def _load_legacy(self, raw: SingleJson) -> None:
        """Read the checkpoint of version 1.0 so an upgrade sends nothing twice.

        It kept one flat list of the newest ids: ``incident:<id>``
        for a handled incident and, for each signal sent, the bare alert id or
        ``<incident id>:<alert id>``.

        The list was cut at the front when it grew, so an incident older than
        its first entries may have been ingested and dropped from it since.
        Such an incident is not sent again in full; only signals that joined
        it after the upgrade are.
        """
        watermark = str(raw.get("watermark") or "").strip()
        self.origin_from = str(raw.get("origin_from") or "").strip()
        finished_backfill = not raw.get("incomplete") and str(raw.get("query_mode") or "") != "created"
        resume_from = watermark if (watermark and finished_backfill) else (self.origin_from or watermark)
        if resume_from:
            self.position = FeedPosition(resume_from, 0)
        seen_at = watermark or self.origin_from
        self.legacy_through = seen_at
        self.legacy_ids = [item.strip() for item in _strings(raw.get("ingested_ids"))]
        self.legacy_kept = {key: raw[key] for key in _LEGACY_KEPT_KEYS if key in raw}
        first_incidents: list[str] = []
        for key in self.legacy_ids:
            incident_id = ""
            if key.startswith(_LEGACY_INCIDENT_PREFIX):
                incident_id = key[len(_LEGACY_INCIDENT_PREFIX) :]
                if incident_id:
                    self._entry(incident_id, seen_at)["l"] = 1
            else:
                owner, _, alert_id = key.partition(":")
                if alert_id and is_graphql_alert_id(owner):
                    incident_id = owner
                    entry = self._entry(incident_id, seen_at)
                    short = signal_key(alert_id)
                    if short not in entry["s"]:
                        entry["s"].append(short)
                elif is_graphql_alert_id(key):
                    short = signal_key(key)
                    if short not in self.legacy_signals:
                        self.legacy_signals.append(short)
            if incident_id and len(first_incidents) < _LEGACY_FLOOR_SAMPLE and _is_time_ordered(incident_id):
                first_incidents.append(incident_id.lower())
        if seen_at:
            # Version 1.0 named an incident and none of its signals. Its case stays as it is: the signals the
            # incident had then are not sent into it now, only signals created after that version's last run.
            for entry in self.incidents.values():
                if entry.get("l") and not entry.get("s") and not entry.get("h"):
                    entry["h"] = seen_at
        # A list that was never cut names everything the earlier version ingested: no incident is in doubt.
        self.legacy_cut = len(self.legacy_ids) >= _LEGACY_LIST_FULL
        self.legacy_floor = max(first_incidents, default="") if self.legacy_cut else ""

    def _merge_rollback(self, raw: SingleJson) -> None:
        """Take in what version 1.0 ingested when the integration was rolled back and then upgraded again.

        Version 1.0 keeps this version's keys untouched and moves only its
        own, so its watermark no longer matches the position saved here.
        Without this, every incident it ingested in between is sent again.
        The position stays where this version left it: what changed since is
        read again, and only what neither version sent goes out.
        """
        watermark = str(raw.get("watermark") or "").strip()
        if not watermark or not self.position or watermark == self.position.updated_from:
            return
        earlier = ConnectorState()
        earlier._load_legacy(raw)
        for incident_id, theirs in earlier.incidents.items():
            mine = self.incidents.get(incident_id)
            if mine is not None:
                mine["s"].extend(key for key in theirs["s"] if key not in mine["s"])
            elif not self.forgot(incident_id):
                self.incidents[incident_id] = theirs
        known = {key for entry in self.incidents.values() for key in entry["s"]}.union(self.legacy_signals)
        self.legacy_signals.extend(key for key in earlier.legacy_signals if key not in known)
        self.legacy_through = max(self.legacy_through, earlier.legacy_through, key=time_order)

    def dump(self) -> SingleJson:
        data: SingleJson = {
            "v": CHECKPOINT_VERSION,
            "position": self.position.to_json() if self.position else None,
            "origin_from": self.origin_from,
            "evicted_through": self.evicted_through,
            "forgotten": self.forgotten,
            "incidents": self.incidents,
            "failures": self.failures,
        }
        if self.hold_through:
            data["hold"] = {"t": self.hold_through, "f": self.hold_filters}
        if self.legacy_through:
            data.update({
                "legacy_signals": self.legacy_signals,
                "legacy_floor": self.legacy_floor,
                "legacy_through": self.legacy_through,
                "legacy_cut": self.legacy_cut,
            })
        if self.legacy_ids and self.position:
            # The keys version 1.0 reads. If the integration is rolled
            # back, the earlier version resumes from here instead of starting
            # over and sending its whole backfill window a second time.
            data.update({
                "ingested_ids": self.legacy_ids,
                "watermark": self.position.updated_from,
                "incomplete": False,
                "query_mode": "updated",
                **self.legacy_kept,
            })
        return data

    def _entry(self, incident_id: str, seen_at: str) -> SingleJson:
        entry = self.incidents.get(incident_id)
        if entry is None:
            entry = {"s": [], "t": seen_at}
            self.incidents[incident_id] = entry
            self._note_for_rollback(f"{_LEGACY_INCIDENT_PREFIX}{incident_id}")
        return entry

    def _note_for_rollback(self, key: str) -> None:
        """Add what this version ingests to the earlier version's id list, in that version's form.

        The list is kept for a rollback (see ``dump``). Without these
        entries the earlier version would send every incident this version
        ingested a second time.
        """
        if not self._rollback_ready or key in self._legacy_set:
            return
        self.legacy_ids.append(key)
        self._legacy_set.add(key)
        if len(self.legacy_ids) > _LEGACY_LIST_MAX:
            self.legacy_ids = self.legacy_ids[-_LEGACY_LIST_MAX:]
            self._legacy_set = set(self.legacy_ids)

    def knows(self, incident_id: str) -> bool:
        return incident_id in self.incidents

    def has_earlier_case(self, incident_id: str) -> bool:
        """True for an incident whose case an earlier version opened: that case holds the earlier version's alerts."""
        return bool((self.incidents.get(incident_id) or {}).get("l"))

    def note_earlier_case(self, incident_id: str) -> None:
        """An incident that lives in a case of version 1.0 without an alert of its own from that version."""
        entry = self.incidents.get(incident_id)
        if entry is not None and not entry.get("l"):
            entry["l"] = _IN_EARLIER_CASE

    def earlier_alerts(self, incident_ids: set[str]) -> int:
        """How many of these incidents version 1.0 sent an alert for."""
        return sum(1 for item in incident_ids if (self.incidents.get(item) or {}).get("l") == 1)

    def forgot(self, incident_id: str) -> bool:
        """True for an incident this version ingested and then dropped from its memory."""
        return signal_key(incident_id) in self._forgotten_set

    def sent(self, incident_id: str) -> set[str]:
        return set((self.incidents.get(incident_id) or {}).get("s") or [])

    def sent_before(self, incident_id: str) -> str:
        """Signals created up to this time count as handled, for an incident re-admitted after it was forgotten."""
        return str((self.incidents.get(incident_id) or {}).get("h") or "")

    def merged_sources(self, incident_id: str) -> list[str]:
        """Incidents that were merged into this one, as noted when the connector last handled it."""
        return list((self.incidents.get(incident_id) or {}).get("m") or [])

    def grouping_incident(self, incident_id: str) -> str:
        return str((self.incidents.get(incident_id) or {}).get("g") or incident_id)

    def remember(
        self,
        incident_id: str,
        seen_at: str,
        grouping_incident: str = "",
        handled_through: str = "",
        merged_sources: list[str] | None = None,
        signals: int | None = None,
    ) -> None:
        entry = self._entry(incident_id, seen_at)
        if signals is not None:
            # How many of the incident's signals were accounted for: one that joins without moving the
            # incident's lastUpdated shows only in this count.
            entry["n"] = int(signals)
        for source_id in merged_sources or []:
            if source_id != incident_id and source_id not in entry.setdefault("m", []):
                entry["m"].append(source_id)
        if seen_at:
            entry["t"] = seen_at
        if grouping_incident and grouping_incident != incident_id and not entry.get("g"):
            entry["g"] = grouping_incident
        if handled_through and not entry.get("h"):
            entry["h"] = handled_through

    def mark_sent(self, incident_id: str, alert_id: str, seen_at: str) -> None:
        entry = self._entry(incident_id, seen_at)
        short = signal_key(alert_id)
        if short not in entry["s"]:
            entry["s"].append(short)
        # In the form the saved list already uses: the signal's own id, or "<incident id>:<signal id>".
        self._note_for_rollback(f"{incident_id}:{alert_id}" if self._legacy_pairs else str(alert_id))

    def forgotten_through(self, incident: SingleJson) -> str:
        """For an incident the connector no longer remembers: the time up to which its signals count as handled.

        Returns "" for an incident that was never ingested. An incident that
        was ingested and then dropped from memory already has its case, so
        only signals created after the returned time are new.
        """
        incident_id = str(incident.get("id") or "").strip()
        if signal_key(incident_id) in self._forgotten_set:
            return self.evicted_through
        if not self.legacy_through or not self.legacy_cut:
            return ""
        if self.legacy_floor and _is_time_ordered(incident_id):
            return self.legacy_through if incident_id.lower() < self.legacy_floor else ""
        if self.legacy_floor:
            return ""
        # The earlier version's list names no incident to compare with: fall back to the creation time.
        horizon = parse_iso_timestamp(self.legacy_through)
        created = parse_iso_timestamp(str(incident.get("createdAt") or ""))
        return self.legacy_through if horizon and created and created <= horizon else ""

    def _size(self) -> int:
        entries = sum(_ENTRY_CHARS + _SIGNAL_CHARS * len(entry.get("s") or []) for entry in self.incidents.values())
        legacy = sum(len(item) + 3 for item in self.legacy_ids) + (
            len(json.dumps(self.legacy_kept)) if self.legacy_kept else 0
        )
        return entries + legacy + _SIGNAL_CHARS * (len(self.forgotten) + len(self.legacy_signals))

    def prune(self, limit: int = CHECKPOINT_MAX_INCIDENTS, max_chars: int = CHECKPOINT_MAX_CHARS) -> int:
        """Drop the incidents that changed longest ago once the memory is full.

        SecOps refuses a connector context value above 3,000,000 characters,
        and a refused save would make the next run send everything again.
        A dropped incident leaves its short key behind, so the connector
        still knows that it has a case.
        """
        self._drop_legacy_state()
        if len(self.incidents) <= max(int(limit), 1) and self._size() <= max_chars:
            return 0
        oldest_first = sorted(self.incidents.items(), key=lambda item: time_order(item[1].get("t")))
        size = self._size()
        dropped = 0
        for incident_id, entry in oldest_first:
            if len(self.incidents) <= max(int(limit), 1) and size <= max_chars:
                break
            self.evicted_through = max(self.evicted_through, str(entry.get("t") or ""), key=time_order)
            size -= _ENTRY_CHARS + _SIGNAL_CHARS * len(entry.get("s") or []) - _SIGNAL_CHARS
            del self.incidents[incident_id]
            self.failures.pop(incident_id, None)
            key = signal_key(incident_id)
            if key not in self._forgotten_set:
                self.forgotten.append(key)
                self._forgotten_set.add(key)
            dropped += 1
        if len(self.forgotten) > CHECKPOINT_FORGOTTEN_MAX:
            self.forgotten = self.forgotten[-CHECKPOINT_FORGOTTEN_MAX:]
            self._forgotten_set = set(self.forgotten)
        return dropped

    def _drop_legacy_state(self) -> None:
        """Stop carrying the earlier version's id list once a rollback is no longer plausible."""
        if not self.legacy_ids or not self.position:
            return
        upgraded = parse_iso_timestamp(self.legacy_through)
        current = parse_iso_timestamp(self.position.updated_from)
        if upgraded and current and current - upgraded > timedelta(days=LEGACY_STATE_KEEP_DAYS):
            self.legacy_ids = []
            self.legacy_kept = {}

    def start_position(self, now: datetime, backfill_days: int, lookback_minutes: int) -> FeedPosition:
        """Where this run starts reading: the saved position, moved back by the lookback."""
        if self.position is None:
            origin = now - timedelta(days=backfill_days)
            self.origin_from = to_iso(origin)
            return FeedPosition(self.origin_from, 0)
        if self.position.offset:
            return self.position
        saved = parse_iso_timestamp(self.position.updated_from)
        if saved is None:
            return self.position
        return FeedPosition(to_iso(saved - timedelta(minutes=lookback_minutes)), 0)
