"""The Sync Cases job's memory and services for one run."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from TIPCommon.base.job.job_case import JobCase
from TIPCommon.data_models import CaseDataStatus

from . import constants
from .case_content import (
    extract_incident_id_from_ticket,
    extract_signal_id_from_ticket,
    incident_ids_from_soar_alert,
    parse_alert_additional_properties,
    published_v1_alert_kind,
)
from .exceptions import (
    VegaDeadlineException,
    VegaRateLimitException,
    VegaUnavailableException,
)
from .feed import FeedPosition
from .mapping import (
    related_incidents,
    user_status,
)
from .secops_cases import (
    read_case,
)
from .sync_state import CaseSyncState
from .utils import to_iso

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.interfaces.logger import ScriptLogger
    from TIPCommon.data_models import AlertCard, CaseDetails, Container
    from TIPCommon.types import ChronicleSOAR, SingleJson

    from .VegaManager import VegaManager


_CASE_CONTEXT = 1
_INDEX_VERSION = 1
_MAX_CASE_FAILURES = 5
# A write one side is owed is tried for about a day, at most every 30 minutes. A closed case does not change
# again, so giving up after the first few attempts left its Vega incident open for good.
OWED_WRITE_ATTEMPTS = 52
READ_FAILURES = 4
# Runs on which SecOps must answer "no such case" before the case counts as gone.
_NOT_FOUND_READS = 2
# How long the record that a case was merged away can serve as proof of a case merge.
EVIDENCE_MS = 24 * 3_600_000
# SecOps limits a job context value to 3,000,000 characters.
_INDEX_MAX_CHARS = 2_400_000
_RETRY_MAX_MINUTES = 30
# After the first attempts a case is not given up: a closed case never changes again, so an outage longer
# than those attempts left its Vega incident open for good. It is tried every few hours for about a month.
_SLOW_RETRY_MINUTES = 360
_SLOW_RETRY_ATTEMPTS = 120
# Cases without the "Vega" tag that one run opens to see whether they hold Vega alerts.
PROBE_LIMIT = 25
_PROBED_MEMORY = 5000
CLIENT_ERROR = re.compile(r"\s*(4\d\d) Client Error")
_NOT_FOUND = re.compile(r"(?<!\d)404 (client error|not found)|\bnot found\b|does not exist", re.IGNORECASE)
# The part of a run's time that case lookups may use; the rest is for syncing cases.
_LOOKUP_TIME_SHARE = 1 / 3
_MERGE_DEPTH = 5
_STOP_RESERVE_SECONDS = 5
GONE, MERGED, HOLDS, EMPTY, UNKNOWN, UNREADABLE = "gone", "merged", "holds", "empty", "unknown", "unreadable"
# Vega is unreachable, throttling or out of time: stop the run, nothing is wrong with the case.
STOP_ERRORS = (VegaDeadlineException, VegaRateLimitException, VegaUnavailableException)


def refused(exc: Exception) -> bool:
    """True when SecOps answered that the request itself is wrong (4xx): sending it again cannot help."""
    status = getattr(getattr(exc, "response", None), "status_code", None)
    if not isinstance(status, int):
        # The SDK raises a plain exception whose text starts with the HTTP error: "400 Client Error: ...".
        match = CLIENT_ERROR.match(str(exc))
        status = int(match.group(1)) if match else None
    return isinstance(status, int) and 400 <= status < 500 and status not in (408, 429)


def is_not_found(exc: Exception) -> bool:
    """True when SecOps answered that the case does not exist, as opposed to failing to answer."""
    status = getattr(getattr(exc, "response", None), "status_code", None)
    if isinstance(status, int):
        return status == 404
    # The SDK raises a plain exception with the HTTP error as text. A 404 that is part of a case id is not one.
    return bool(_NOT_FOUND.search(str(exc)))


def ms_to_iso(ms: int) -> str:
    return to_iso(datetime.fromtimestamp(max(0, int(ms)) / 1000.0, tz=timezone.utc))


def is_incident_alert(alert: AlertCard) -> bool:
    """True for the alert that stands for an incident itself, of this version or of version 1.0."""
    ticket = str(getattr(alert, "ticket_id", None) or "")
    return bool(extract_incident_id_from_ticket(ticket) and not extract_signal_id_from_ticket(ticket)) or (
        published_v1_alert_kind(alert) == "incident"
    )


def comments_marker(incident: SingleJson) -> str:
    comments = [row for row in incident.get("comments") or [] if isinstance(row, dict)]
    last = str(comments[-1].get("addedAt") or "") if comments else ""
    return f"{len(comments)}:{last}"


def incident_ids_of_case(job_case: JobCase) -> list[str]:
    """Vega incident ids on the case's alerts; the incident with the most alerts first."""
    counts: dict[str, int] = {}
    for alert in job_case.case_detail.alerts or []:
        if published_v1_alert_kind(alert) == "signal":
            # Version 1.0 put signals in "cluster" cases and cases of their own. Those stay as they are;
            # the incident's case is the one with its incident alert.
            continue
        for incident_id in incident_ids_from_soar_alert(alert):
            counts[incident_id] = counts.get(incident_id, 0) + 1
    # sorted() is stable: incidents with equal counts keep the order SecOps lists their alerts in.
    return sorted(counts, key=lambda incident_id: -counts[incident_id])


def has_vega_tag(job_case: JobCase) -> bool:
    wanted = constants.SYNC_ALERTS_TAG.casefold()
    return any(name.casefold() == wanted for name in case_tag_names(job_case))


def signal_ids(job_case: JobCase) -> list[str]:
    ids: list[str] = []
    for alert in job_case.case_detail.alerts or []:
        signal_id = extract_signal_id_from_ticket(str(getattr(alert, "ticket_id", None) or ""))
        if signal_id and signal_id not in ids:
            ids.append(signal_id)
    return ids


def alert_count(detail: CaseDetails) -> int:
    """Alerts in the case. The alert list itself can be cut at 50, the count is not."""
    try:
        return max(int(getattr(detail, "alert_count", 0) or 0), len(detail.alerts or []))
    except (TypeError, ValueError):
        return len(detail.alerts or [])


def alerts_of(job_case: JobCase, incident_ids: set[str]) -> int:
    """How many of the case's alerts belong to one of these incidents."""
    return sum(
        1
        for alert in job_case.case_detail.alerts or []
        if incident_ids.intersection(incident_ids_from_soar_alert(alert))
    )


def case_tag_names(job_case: JobCase) -> list[str]:
    names: list[str] = []
    for raw in getattr(job_case.case_detail, "tags", None) or []:
        if isinstance(raw, dict):
            name = str(raw.get("name") or raw.get("displayName") or raw.get("Name") or "").strip()
        else:
            name = str(getattr(raw, "name", None) or getattr(raw, "displayName", None) or raw).strip()
        if name:
            names.append(name)
    return names


def anchor_alert(job_case: JobCase, incident: SingleJson) -> AlertCard | None:
    """The alert that carries what belongs to the incident as a whole: SecOps hangs insights and entities
    on an alert. A case may hold an alert for the incident itself; otherwise the oldest
    alert of this incident stays put, also when the case holds another incident's alerts after a merge."""
    alerts = list(job_case.case_detail.alerts or [])
    own = [alert for alert in alerts if str(incident.get("id")) in incident_ids_from_soar_alert(alert)]
    oldest = min(
        own or alerts, key=lambda alert: int(getattr(alert, "creation_time_unix_time_ms", 0) or 0), default=None
    )
    return next((alert for alert in own if is_incident_alert(alert)), oldest)


class SyncRun:
    """One run of the job: the two systems, the job's memory, and the cases this run has in hand.

    The job's memory is one JSON document in the job context (``index``):
    the cases it tracks, the queue of cases still to sync, retries, and
    what became of cases that are gone. Every step of the job reads and
    writes it through this object, and it is saved once, when the run ends.
    """

    def __init__(
        self,
        *,
        soar: ChronicleSOAR,
        vega: VegaManager,
        log: ScriptLogger,
        params: Container,
        name_id: str,
        now_ms: int,
        last_run_time: int,
        deadline: float | None,
        clock: Callable[[], float],
        earlier_cases: Callable[[], SingleJson],
    ) -> None:
        self.soar = soar
        self.vega = vega
        self.log = log
        self.params = params
        self.name_id = name_id
        self.now_ms = now_ms
        self.last_run_time = last_run_time
        self.deadline = deadline
        self.clock = clock
        self._earlier_cases = earlier_cases
        self.index: SingleJson = {}
        # Kept in the shape version 1.0 reads, so a rollback finds its cases.
        self.processed_items: SingleJson = {}
        self.case_of_incident: dict[str, str] = {}
        self.cases_of_incident: dict[str, list[str]] = {}
        self.guest_case: dict[str, str] = {}
        self.incidents: dict[str, SingleJson] = {}
        self.states: dict[str, CaseSyncState] = {}
        self.users: list[SingleJson] | None = None
        self.users_unavailable = False
        # Vega's labels by name, read once a run when a tag is to become one; and whether Vega refused the key.
        self._label_ids: dict[str, str] | None = None
        self.labels_refused = False
        self.merge_unavailable_logged = False
        self.untagged_logged = False
        # Cases finished, cases that no longer exist, cases to read again, and failed writes of one case.
        self.done: set[str] = set()
        self.gone: set[str] = set()
        self.requeued: set[str] = set()
        self.stale: set[str] = set()
        self.failed_writes: list[str] = []
        self.waiting_for = ""
        self.backlog = False
        self.lookups = 0
        self.lookup_failed = False
        self.merge_records: dict[str, set[str] | None] = {}
        self.field_ids: dict[str, int] = {}
        self.closed_first_waiting = 0
        # Incidents of closed cases this run saw for the first time: older closed cases of them wait once more.
        self.fresh_closed: set[str] = set()

    def vega_label_ids(self, *, refresh: bool = False) -> dict[str, str]:
        """Vega's labels: lower-case name -> id."""
        if self._label_ids is None or refresh:
            self._label_ids = {str(row["name"]).casefold(): str(row["id"]) for row in self.vega.list_labels()}
        return self._label_ids

    def two_way(self, attributes: tuple[str, ...]) -> bool:
        """A two-way switch of the job; on when the job instance does not have the parameter yet."""
        for attribute in attributes:
            value = getattr(self.params, attribute, None)
            if value is not None:
                return bool(value)
        return True

    def load_index(self) -> None:
        raw = self.soar.get_job_context_property(self.name_id, constants.JOB_INDEX_CONTEXT_KEY)
        try:
            index = json.loads(raw) if raw else {}
        except (TypeError, ValueError):
            index = {}
        if not isinstance(index, dict) or int(index.get("v") or 0) != _INDEX_VERSION:
            index = self.first_index()
        index.setdefault("cases", {})
        index.setdefault("pending", [])
        index.setdefault("retry", {})
        index.setdefault("probed", [])
        index.setdefault("gone", {})
        index.setdefault("sweep", 0)
        self.index = index
        refused_ms = int(index.get(constants.LABELS_REFUSED_INDEX_KEY) or 0)
        self.labels_refused = int(self.now_ms) - refused_ms < constants.LABELS_RETRY_MINUTES * 60_000
        # Open cases answer "which case holds this incident"; closed ones are
        # still listed so a reopen in Vega reaches them.
        self.case_of_incident, self.cases_of_incident = {}, {}
        for case_id in sorted(index["cases"], key=lambda item: int(item) if item.isdigit() else 0):
            entry = index["cases"][case_id]
            if not entry.get("i"):
                continue
            self.cases_of_incident.setdefault(str(entry["i"]), []).append(case_id)
            if not entry.get("c") and not entry.get("d"):
                self.case_of_incident.setdefault(str(entry["i"]), case_id)
        # Open cases win over closed ones: a closed case still holds its guests while nothing else does.
        self.guest_case = {
            str(incident_id): case_id
            for case_id, entry in sorted(index["cases"].items(), key=lambda item: bool(item[1].get("c")), reverse=True)
            for incident_id in entry.get("o") or []
        }

    def first_index(self) -> SingleJson:
        """Start the memory of this version, taking over the cases an earlier version tracked."""
        earlier = self._earlier_cases()
        cases = {
            str(case_id): {"i": str(incident_ids[0]), "u": "", "c": 0}
            for case_id, incident_ids in earlier.items()
            if isinstance(incident_ids, list) and incident_ids
        }
        had_earlier_version = bool(earlier) or bool(
            self.soar.get_job_context_property(self.name_id, self.soar.TIMESTAMP_KEY)
        )
        return {
            "v": _INDEX_VERSION,
            # Cases created before this moment were maintained by an earlier
            # version: both sides keep their values until one of them changes.
            "adopt_before": int(self.now_ms) if had_earlier_version else 0,
            # When this version's job first ran. What an analyst did to an older case after this moment is new.
            "started": int(self.now_ms),
            "feed": FeedPosition(ms_to_iso(self.last_run_time), 0).to_json(),
            # Where the one pass over the incidents that were open at this moment stands (see
            # job_discovery.adopt_earlier_cases).
            "adopt": "",
            "cases": cases,
            # Every case the earlier version tracked is recorded as it is on the first runs, before anything
            # changes on it: a later change is then a change, and is copied.
            "pending": list(cases),
            "retry": {},
            "probed": [],
            "gone": {},
            "sweep": 0,
        }

    def save_index(self) -> None:
        horizon = int(self.now_ms) - constants.CLOSED_CASE_TRACK_DAYS * 24 * 3600 * 1000
        cases = self.index.get("cases") or {}
        for case_id in [key for key, entry in cases.items() if entry.get("c") and int(entry["c"]) < horizon]:
            del cases[case_id]
        retry = self.index.get("retry") or {}
        self.index["pending"] = [
            case_id for case_id in self.index.get("pending") or [] if case_id in cases or case_id in retry
        ]
        self.index["retry"] = {case_id: entry for case_id, entry in retry.items() if case_id in self.index["pending"]}
        self.index["probed"] = list(self.index.get("probed") or [])[-_PROBED_MEMORY:]
        self.index["gone"] = {
            incident_id: entry
            for incident_id, entry in (self.index.get("gone") or {}).items()
            if int(self.now_ms) - int(entry.get("t") or 0) <= EVIDENCE_MS
        }
        payload = json.dumps(self.index, separators=(",", ":"))
        if len(payload) > _INDEX_MAX_CHARS:
            # Far more cases than the job was sized for: forget the cases that were closed longest ago first.
            # One that still owes Vega or SecOps a write goes last.
            retry = self.index["retry"]
            closed = sorted(
                (case_id in retry, int(entry["c"]), case_id) for case_id, entry in cases.items() if entry.get("c")
            )
            excess = len(payload) - _INDEX_MAX_CHARS
            evicted: set[str] = set()
            for _owed, _closed_at, case_id in closed:
                if excess <= 0:
                    break
                excess -= len(json.dumps(cases[case_id], separators=(",", ":"))) + len(case_id) + 4
                del cases[case_id]
                evicted.add(case_id)
            self.index["pending"] = [case_id for case_id in self.index["pending"] if case_id not in evicted]
            self.index["retry"] = {case_id: entry for case_id, entry in retry.items() if case_id not in evicted}
            for memory in ("probed", "looked"):
                if memory in self.index:
                    self.index[memory] = self.index[memory][-500:]
            self.log.warn(
                "The job tracks more cases than fit its memory; the longest-closed ones are no longer followed."
            )
            payload = json.dumps(self.index, separators=(",", ":"))
        self.soar.set_job_context_property(
            identifier=self.name_id,
            property_key=constants.JOB_INDEX_CONTEXT_KEY,
            property_value=payload,
        )
        # Kept in the shape earlier versions read, so a rollback finds its cases.
        self.processed_items = {
            case_id: [entry["i"]] for case_id, entry in cases.items() if entry.get("i") and not entry.get("c")
        }

    def state(self, case_id: int | str) -> CaseSyncState:
        key = str(case_id)
        if key not in self.states:
            raw = self.soar.get_context_property(
                context_type=_CASE_CONTEXT,
                identifier=key,
                property_key=constants.CASE_SYNC_STATE_CONTEXT_KEY,
            )
            self.states[key] = CaseSyncState.loads(raw)
        return self.states[key]

    def save_state(self, case_id: int | str, state: CaseSyncState) -> None:
        self.states[str(case_id)] = state
        self.soar.set_context_property(
            context_type=_CASE_CONTEXT,
            identifier=str(case_id),
            property_key=constants.CASE_SYNC_STATE_CONTEXT_KEY,
            property_value=state.dumps(),
        )

    def out_of_time(self) -> bool:
        return self.deadline is not None and self.clock() + _STOP_RESERVE_SECONDS >= self.deadline

    def lookup_time_used(self) -> bool:
        if self.deadline is None:
            return False
        return self.clock() >= self.deadline - constants.JOB_TIME_BUDGET_SECONDS * (1 - _LOOKUP_TIME_SHARE)

    def queue(self, case_id: str) -> None:
        case_id = str(case_id)
        if not case_id:
            return
        self.requeued.add(case_id)
        if case_id not in self.index["pending"]:
            self.index["pending"].append(case_id)

    def retry_later(
        self,
        case_id: str,
        *,
        limit: int | None = _MAX_CASE_FAILURES,
        max_minutes: int = _RETRY_MAX_MINUTES,
    ) -> bool:
        """Schedule another attempt after a pause that doubles each time. False when the attempts are used up.

        A case whose attempts are used up counts as handled for this run and
        stays in the queue for a slow attempt (see ``is_parked``), until
        those are used up as well.
        """
        retry = self.index["retry"]
        entry = retry.setdefault(case_id, {"f": 0})
        entry["f"] = int(entry.get("f") or 0) + 1
        parked = limit is not None and entry["f"] >= limit
        if parked and entry["f"] >= limit + _SLOW_RETRY_ATTEMPTS:
            retry.pop(case_id, None)
            return False
        minutes = min(2 ** (entry["f"] - 1), _SLOW_RETRY_MINUTES if parked else max_minutes)
        # A few seconds short of whole minutes, so the run scheduled at that minute already takes the case.
        entry["n"] = int(self.now_ms) + minutes * 60_000 - 10_000
        if parked:
            entry["p"] = 1
            if case_id not in self.index["pending"]:
                self.index["pending"].append(case_id)
            return False
        entry.pop("p", None)
        self.queue(case_id)
        return True

    def is_parked(self, case_id: str) -> bool:
        """True for a case that failed on every quick attempt and now waits for a slow one."""
        return bool((self.index["retry"].get(case_id) or {}).get("p"))

    def is_due(self, case_id: str) -> bool:
        return int((self.index["retry"].get(case_id) or {}).get("n") or 0) <= int(self.now_ms)

    def forget_case(self, case_id: str, why: str, *, gone: str = "") -> None:
        """Stop tracking a case that no longer holds a Vega incident: merged away, emptied or deleted.

        ``gone`` records how the incident lost its case: ``MERGED`` when
        SecOps itself reports the case as merged, ``GONE`` when SecOps no
        longer returns it. A case that then holds its alerts continues it;
        only the first is proof enough to merge incidents in Vega.
        """
        case_id = str(case_id)
        entry = self.index["cases"].pop(case_id, None)
        self.index["retry"].pop(case_id, None)
        self.gone.add(case_id)
        self.done.add(case_id)
        if not entry:
            return
        self.log.info(f"Case {case_id} is no longer tracked: {why}.")
        incident_id = str(entry.get("i") or "")
        if gone and incident_id and not entry.get("c"):
            record: SingleJson = {"c": case_id, "t": int(self.now_ms)}
            if gone == MERGED:
                record["p"] = 1
            if entry.get("u") or entry.get("w"):
                # Synced by this version at least once: what happened to it happened under this version.
                record["s"] = 1
            self.index["gone"][incident_id] = record
        holders = self.cases_of_incident.get(incident_id) or []
        if case_id in holders:
            holders.remove(case_id)
        if self.case_of_incident.get(incident_id) == case_id:
            self.case_of_incident.pop(incident_id, None)
            for other in holders:
                if not (self.index["cases"].get(other) or {}).get("c"):
                    self.case_of_incident[incident_id] = other
                    break

    def read_case(self, case_id: str) -> CaseDetails:
        return read_case(self.soar, case_id, case_expand=["tags"], alert_expand=["ClosureDetails"])

    def read_failed(self, case_id: str, exc: Exception) -> str:
        """What a failed read of a case means: it is gone, it may come back, or reading it is given up for now.

        Only "SecOps has no such case", seen on two runs, counts as gone. Any
        other error says nothing about the case: a few minutes of SecOps
        errors must never look like a case that was merged away.
        """
        retry = self.index["retry"]
        entry = retry.setdefault(case_id, {"f": 0})
        if is_not_found(exc):
            entry["nf"] = int(entry.get("nf") or 0) + 1
            if entry["nf"] >= _NOT_FOUND_READS:
                retry.pop(case_id, None)
                return GONE
        if self.retry_later(case_id, limit=READ_FAILURES):
            return UNKNOWN
        tracked = self.index["cases"].get(case_id)
        if tracked is not None:
            tracked["x"] = int(self.now_ms)
        return UNREADABLE

    def read_ok(self, case_id: str) -> None:
        """A case that could be read exists: drop every note that says otherwise."""
        tracked = self.index["cases"].get(case_id)
        if tracked is not None:
            tracked.pop("x", None)
        gone = self.index["gone"]
        for incident_id in [key for key, record in gone.items() if str(record.get("c")) == case_id]:
            del gone[incident_id]

    def incident(self, incident_id: str) -> SingleJson:
        incident_id = str(incident_id or "").strip()
        if not incident_id:
            return {}
        if incident_id not in self.incidents:
            found = self.vega.get_incidents_by_ids([incident_id])
            self.incidents[incident_id] = found.get(incident_id) or {}
        return self.incidents[incident_id]

    def live(self, incident: SingleJson, depth: int = 0) -> SingleJson | None:
        """The incident itself, or the incident it was merged into: a merged incident's case follows its target.

        None while Vega does not show the target yet. A merge into a new
        incident stays hidden until Vega has named it, and the case must
        wait for it instead of being closed with the merged incident.
        """
        if not incident or user_status(incident) != constants.MERGED_USER_STATUS or depth >= _MERGE_DEPTH:
            return incident
        if not self.vega.relations_supported:
            return incident
        targets = related_incidents(incident, constants.RELATION_MERGED_INTO)
        target = self.incident(targets[-1]) if targets else {}
        return self.live(target, depth + 1) if target else None

    def holder_of(self, incident_id: str, case_id: str, created_ms: int = 0) -> str:
        """Another tracked case that this incident belongs to: its own case, open or closed, or the case that
        took in its case. '' when there is none. A case created after the incident's case was closed is not
        one alert taken out of it: it is the incident's next case."""
        own = self.case_of_incident.get(incident_id)
        if own and own != case_id:
            return own
        for other in self.cases_of_incident.get(incident_id, []):
            closed_at = int((self.index["cases"].get(other) or {}).get("c") or 0)
            if other != case_id and other not in self.gone and not (closed_at and created_ms > closed_at):
                return other
        guest = self.guest_case.get(incident_id)
        return guest if guest and guest != case_id and guest not in self.gone else ""

    def fate_of(self, case_id: str) -> str:
        """What became of a tracked case: merged (SecOps says so), gone, emptied, alive, or not known yet."""
        if case_id in self.gone:
            return GONE
        try:
            detail = self.read_case(case_id)
        except Exception as exc:
            outcome = self.read_failed(case_id, exc)
            if outcome == UNKNOWN:
                self.log.info(f"Unable to read case {case_id}; it is tried again: {exc}")
            return outcome
        if getattr(detail, "status", None) == CaseDataStatus.MERGED:
            return MERGED
        self.read_ok(case_id)
        holds_vega_alerts = incident_ids_of_case(JobCase(case_detail=detail, modification_time=0))
        return HOLDS if holds_vega_alerts else EMPTY

    def alerts_in(self, case_id: str) -> int:
        """Alerts in another case: what the job counted at its last sync, or what SecOps says now."""
        counted = self.state(case_id).alert_count
        if counted:
            return counted
        try:
            return alert_count(self.read_case(case_id))
        except Exception:
            return 0

    def case_alert_limit(self, detail: CaseDetails) -> int:
        """How many alerts this case can hold: SecOps's limit per case, or the connector's own when that is lower.

        The connector writes the number it works with on every alert it sends; the newest alert has the
        current one. 0 when neither is known.
        """
        setup = self.index.setdefault("setup", {})
        limit = int(setup.get("limit") or 0)
        alerts = sorted(
            detail.alerts or [],
            key=lambda alert: int(getattr(alert, "creation_time_unix_time_ms", 0) or 0),
            reverse=True,
        )
        for alert in alerts:
            properties = parse_alert_additional_properties(getattr(alert, "additional_properties", None))
            try:
                cap = int(properties.get("vega_case_alert_limit") or 0)
            except (TypeError, ValueError):
                cap = 0
            if cap > 0:
                # A case version 1.0 opened has no alert that says so: the newest alert the job has seen
                # anywhere tells it what the connector works with now.
                sent = int(getattr(alert, "creation_time_unix_time_ms", 0) or 0)
                if sent >= int(setup.get("cap_t") or 0):
                    setup["cap"], setup["cap_t"] = cap, sent
                else:
                    # A newer alert elsewhere says what the connector works with now.
                    cap = int(setup.get("cap") or cap)
                return min(limit, cap) if limit else cap
        cap = int(setup.get("cap") or 0)
        return min(limit, cap) if limit and cap else limit or cap
