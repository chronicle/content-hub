"""Turn changed Vega incidents into the signal alerts of one SecOps case each.

One Vega incident is one SecOps case and one Vega signal is one SecOps alert:
every alert of an incident carries the grouping identifier
``Vega:incident:<id>``. The connector sends the incident's signals, the
top-ranked first when there are more than Max Alerts in Case, and on later
runs the signals that joined since. The Sync Cases job maintains the case.
"""

from __future__ import annotations

import logging
import time
from collections import deque
from datetime import timedelta
from typing import TYPE_CHECKING

from .case_content import build_case_description, case_priority, incident_case_title
from .checkpoint import ConnectorState, signal_key
from .constants import (
    ALERT_EVENTS_ID_BATCH,
    CLOSED_USER_STATUSES,
    ENTITY_TYPE_ALERT,
    ENTITY_TYPE_INCIDENT,
    GRAPHQL_PAGE_SIZE,
    ID_LOOKUP_FROM,
    INVESTIGATION_HOLD_LOOKBACK_DAYS,
    INVESTIGATION_HOLD_MAX_INCIDENTS,
    INVESTIGATION_MAX_WAIT_MINUTES,
    MAX_ALERTS_IN_CASE_DEFAULT,
    MAX_EVENTS_PER_ALERT_DEFAULT,
    MERGED_USER_STATUS,
    PENDING_INVESTIGATION_STATUSES,
    RELATION_MERGED_FROM,
    SOAR_ALERT_TYPE_ALERT,
    TEST_RUN_MAX_FETCH,
)
from .exceptions import VegaDeadlineException, VegaRateLimitException, VegaUnavailableException
from .feed import FeedPosition, read_changes
from .mapping import (
    collect_label_tags,
    incident_alert_stubs,
    index_alert_records,
    is_graphql_alert_id,
    merge_related_alert,
    rank_signals,
    record_alert_ids,
    record_display_id,
    record_id,
    record_label_tags,
    record_name,
    related_incidents,
    set_soar_meta,
    user_status,
)
from .utils import (
    format_user_facing_error,
    parse_backfill_days,
    parse_iso_timestamp,
    parse_lookback_minutes,
    resolve_incident_filters,
    time_order,
    to_graphql_enum,
    to_iso,
    utc_now,
    write_log,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.types import SingleJson

logger = logging.getLogger(__name__)

# Seconds an incident needs at most: one signal lookup and three event pages.
_INCIDENT_TIME_RESERVE = 20
# An incident that keeps failing goes in without what Vega does not return, once its failures add up to this.
# A failure in a run that sent another incident is the incident's own and counts for five: three such runs.
# A failure in a run that sent nothing may be Vega's and counts for one: fifteen runs, so that a short outage
# of the event store costs no alert its events, and a long one keeps no incident out of SecOps.
_FAILURE_LIMIT = 15
_OWN_FAILURE = 5
# This many incidents failing one after the other mean Vega has a problem, not the incidents. Fewer are
# passed over within the run, so that the incidents behind them still go in and show whose fault it is.
_OUTAGE_AFTER_FAILURES = 5
# A change this recent is read again: Vega moves lastUpdated at most once a
# second, so a signal that joins in the same second leaves no trace of its own.
_SETTLED_AFTER_SECONDS = 120
# Vega is throttling or the run is out of time: stop here, nothing is wrong with the incident. An unreachable
# Vega is not in this list on purpose: one incident whose query always times out must not hold up the rest,
# so that is handled as a failure of the incident, and _OUTAGE_AFTER_FAILURES in a row end the run as an outage.
_STOP_ERRORS = (VegaDeadlineException, VegaRateLimitException)
# A failed request that took this long was not refused: Vega could not finish it.
_SLOW_FAILURE_SECONDS = 20
# The pass over held incidents asks again for this much of what the pass before covered.
_HOLD_OVERLAP_MINUTES = 2
_SENT, _NOTHING_NEW, _FAILED, _STOP = "sent", "nothing new", "failed", "stop"
_FILTERED_FIELDS = (
    ("severities", "severity"),
    ("user_statuses", "userStatus"),
    ("investigation_statuses", "investigationStatus"),
    ("verdicts", "verdict"),
)


def _signal_count(incident: SingleJson) -> int:
    """How many signals Vega says the incident has."""
    try:
        return max(int(incident.get("alertsCount") or 0), len(incident_alert_stubs(incident)))
    except (TypeError, ValueError):
        return len(incident_alert_stubs(incident))


class IngestionPipeline:
    """Poll Vega and return the alert records for one connector run."""

    def __init__(
        self,
        manager: object,
        lookback_minutes: str,
        backfill_days: str,
        incident_severities: str = "",
        incident_user_statuses: str = "",
        incident_investigation_statuses: str = "",
        incident_verdicts: str = "",
        max_alerts_in_case: int = MAX_ALERTS_IN_CASE_DEFAULT,
        max_events_in_alert: int | None = None,
        max_fetch: int | None = None,
        logger_instance: object = None,
        clock: Callable[[], float] | None = None,
        now: object = None,
    ) -> None:
        self.manager = manager
        self.max_fetch = max_fetch
        self.lookback_minutes = parse_lookback_minutes(lookback_minutes)
        self.backfill_days = parse_backfill_days(backfill_days)
        self.max_alerts_in_case = (
            MAX_ALERTS_IN_CASE_DEFAULT if max_alerts_in_case is None else max(1, int(max_alerts_in_case))
        )
        self.max_events_in_alert = (
            MAX_EVENTS_PER_ALERT_DEFAULT if max_events_in_alert is None else max(0, int(max_events_in_alert))
        )
        self.incident_filters = resolve_incident_filters({
            "incident_severities": incident_severities,
            "incident_user_statuses": incident_user_statuses,
            "incident_investigation_statuses": incident_investigation_statuses,
            "incident_verdicts": incident_verdicts,
        })
        self.logger = logger_instance or logger
        self._clock = clock or time.monotonic
        self._now = now or utc_now
        self._deadline: float | None = None
        self._reserve = float(_INCIDENT_TIME_RESERVE)
        self._state = ConnectorState()
        self._records: list[tuple[str, SingleJson]] = []
        self._failed_now: list[str] = []
        self._reached: FeedPosition | None = None
        self._handled = 0
        self._sent = 0

    def _log(self, level: str, msg: str, *args: object) -> None:
        write_log(self.logger, level, msg, *args)

    # ------------------------------------------------------------------ Vega reads

    def _filter_variables(
        self, *, investigation_statuses: list[str] | None, severities: list[str] | None
    ) -> SingleJson:
        filters = self.incident_filters
        variables: SingleJson = {
            "severities": severities,
            "userStatuses": filters["user_statuses"],
            "investigationStatuses": investigation_statuses,
            "verdicts": filters["verdicts"],
        }
        return {key: value for key, value in variables.items() if value is not None}

    def _fetch_feed_page(self, updated_from: str, offset: int, limit: int) -> list[SingleJson]:
        """Every incident that changed, whatever its state.

        The connector's filters decide which incidents get a case. They are
        applied here, not in the query, because an incident that already has
        a case keeps receiving its new signals after it leaves a filter.
        """
        variables = {
            "from": ID_LOOKUP_FROM,
            "updatedFrom": updated_from,
            "sortBy": "UPDATED_AT",
            "sortOrder": "ASC",
        }
        return self.manager.get_incidents(variables, max_records=limit, start_offset=offset, page_size=limit, lean=True)

    def _matches_filters(self, incident: SingleJson, *, overdue: bool = False) -> bool:
        for name, field in _FILTERED_FIELDS:
            allowed = self.incident_filters[name]
            if allowed is None or (overdue and name == "investigation_statuses"):
                continue
            if to_graphql_enum(str(incident.get(field) or "").strip().upper()) not in allowed:
                return False
        return True

    def first_position(self) -> SingleJson:
        """The checkpoint of a connector that has not read anything yet, with the place its first run starts."""
        state = ConnectorState.load(None)
        state.position = state.start_position(self._now(), self.backfill_days, self.lookback_minutes)
        return state.dump()

    def _all_stubs(self, incident: SingleJson) -> list[SingleJson]:
        """Every signal of the incident. The list query can return only part of a long list."""
        stubs = incident_alert_stubs(incident)
        try:
            expected = int(incident.get("alertsCount") or 0)
        except (TypeError, ValueError):
            expected = 0
        if expected <= len(stubs):
            return stubs
        full = self.manager.get_incident(record_id(incident, ENTITY_TYPE_INCIDENT))
        full_stubs = incident_alert_stubs(full) if isinstance(full, dict) else []
        return full_stubs if len(full_stubs) > len(stubs) else stubs

    def _fetch_signals(self, stubs: list[SingleJson], *, degraded: bool = False) -> list[SingleJson]:
        """Full signal records for the stubs; a stub stands in for a signal Vega does not return.

        Vega answers an id lookup with the signals it finds and says nothing
        about the others. A signal is never left out for that: it is sent
        with its name.
        """
        ids = [key for stub in stubs for key in record_alert_ids(stub)[:1]]
        graphql_ids = [item for item in ids if is_graphql_alert_id(item)]
        try:
            found = self.manager.get_alerts_by_ids(graphql_ids, tolerant=degraded)
        except _STOP_ERRORS:
            raise
        except Exception as exc:
            if not degraded:
                raise
            # The incident list already gave every signal's id, name and time.
            self._log(
                "warn", "Vega did not return the signals of an incident; they are sent with their name only: %s", exc
            )
            found = []
        index = index_alert_records(found)
        if len(found) < len(graphql_ids):
            self._log(
                "warn",
                "Vega did not return %s signal(s) asked for by id; they are sent with their name only.",
                len(graphql_ids) - len(found),
            )
        resolved: list[SingleJson] = []
        for stub in stubs:
            full = next((index[key] for key in record_alert_ids(stub) if key in index), None)
            resolved.append(merge_related_alert(stub, full))
        return resolved

    def _fetch_events(self, signals: list[SingleJson], *, degraded: bool = False) -> dict[str, list[SingleJson]]:
        """Raw events per signal. A failure fails the incident, which is then tried again on the next run.

        SecOps builds a case's entities from events and an alert cannot be
        sent a second time, so an alert goes out without its events only
        after the lookup has failed on several runs (``degraded``).
        """
        if self.max_events_in_alert == 0:
            return {}
        ids = [record_id(signal, ENTITY_TYPE_ALERT) for signal in signals]
        ids = [item for item in ids if item]
        events: dict[str, list[SingleJson]] = {}
        for start in range(0, len(ids), ALERT_EVENTS_ID_BATCH):
            batch = ids[start : start + ALERT_EVENTS_ID_BATCH]
            asked = self._clock()
            try:
                events.update(
                    self.manager.get_all_alerts_events(batch, max_records=self.max_events_in_alert, tolerant=degraded)
                    or {}
                )
            except _STOP_ERRORS:
                raise
            except Exception as exc:
                if not degraded:
                    raise
                # Vega also reports a request it could not finish as an error after a long wait.
                if isinstance(exc, VegaUnavailableException) or self._clock() - asked >= _SLOW_FAILURE_SECONDS:
                    # Vega did not answer. Asking for the rest would wait as long for each and end the run.
                    self._log(
                        "warn",
                        "Vega did not return the events of %s signal(s); they are sent without raw events: %s",
                        len(ids) - start,
                        exc,
                    )
                    break
                # Vega refused the request: one signal's events can fail it for all ten. Each is asked for
                # alone, so only that one goes without.
                gave_up = False
                for position, signal_id in enumerate(batch):
                    asked = self._clock()
                    try:
                        events.update(
                            self.manager.get_all_alerts_events([signal_id], max_records=self.max_events_in_alert) or {}
                        )
                    except _STOP_ERRORS:
                        raise
                    except Exception as single:
                        self._log(
                            "warn",
                            "Vega did not return the events of signal %s; it is sent without raw events: %s",
                            signal_id,
                            single,
                        )
                        if (
                            isinstance(single, VegaUnavailableException)
                            or self._clock() - asked >= _SLOW_FAILURE_SECONDS
                        ):
                            self._log(
                                "warn",
                                "Vega stopped answering; %s more signal(s) are sent without raw events.",
                                len(ids) - start - position - 1,
                            )
                            gave_up = True
                            break
                if gave_up:
                    break
        return events

    # ------------------------------------------------------------------ one incident

    def _delivered(self, incident: SingleJson) -> tuple[set[str], str, set[str], set[str]]:
        """Signals of this incident that already sit in its SecOps case, and the grouping id to use.

        Vega shares signals between a merged incident and the incident it was
        merged into. The job moves the alerts of the merged incident's case
        into the surviving case, so those signals count as delivered, and new
        alerts go to the grouping id that case already holds.
        """
        incident_id = record_id(incident, ENTITY_TYPE_INCIDENT)
        sent_by_this_version = set(self._state.sent(incident_id))
        delivered = sent_by_this_version | set(self._state.legacy_signals)
        grouping = self._state.grouping_incident(incident_id) if self._state.knows(incident_id) else ""
        # Vega names an incident's direct sources. A source that was itself a merge target brings its own
        # sources along, from what the connector noted when it handled that incident.
        queue = deque(item for item in related_incidents(incident, RELATION_MERGED_FROM) if item != incident_id)
        seen = {incident_id}
        while queue:
            source_id = queue.popleft()
            if source_id in seen or not self._state.knows(source_id):
                continue
            seen.add(source_id)
            delivered |= self._state.sent(source_id)
            sent_by_this_version |= self._state.sent(source_id)
            grouping = grouping or self._state.grouping_incident(source_id)
            queue.extend(self._state.merged_sources(source_id))
        return delivered, grouping or incident_id, sent_by_this_version, seen

    def _fresh(self, changed_at: str) -> bool:
        """True while a change is so recent that a signal may still join it without moving lastUpdated."""
        changed = parse_iso_timestamp(changed_at)
        return changed is None or (self._now() - changed).total_seconds() <= _SETTLED_AFTER_SECONDS

    def _settled(self, incident: SingleJson, changed_at: str) -> bool:
        """True when this exact change was handled before, is old enough that nothing can still join it, and
        the incident has no more signals than were accounted for then."""
        entry = self._state.incidents.get(record_id(incident, ENTITY_TYPE_INCIDENT)) or {}
        if not changed_at or entry.get("t") != changed_at or self._fresh(changed_at):
            return False
        return _signal_count(incident) <= int(entry.get("n") or 0) or "n" not in entry

    def _handle_incident(self, incident: SingleJson, *, overdue: bool = False, degraded: bool = False) -> bool:
        """Package the incident's new signals. Returns whether Vega was asked for signals."""
        incident_id = record_id(incident, ENTITY_TYPE_INCIDENT)
        if not incident_id:
            return False
        label = record_display_id(incident, ENTITY_TYPE_INCIDENT) or incident_id
        changed_at = str(incident.get("lastUpdated") or incident.get("createdAt") or "")
        known = self._state.knows(incident_id)
        status = user_status(incident)
        if known and (status in CLOSED_USER_STATUSES or self._settled(incident, changed_at)):
            self._state.remember(incident_id, changed_at)
            return False
        if not known:
            # A merged incident's signals arrive with the incident it was merged into.
            if status == MERGED_USER_STATUS:
                return False
            if not self._matches_filters(incident, overdue=overdue or self._overdue(incident)):
                return False
        handled_through = self._state.sent_before(incident_id) if known else self._state.forgotten_through(incident)
        delivered, grouping, in_this_case, family = self._delivered(incident)
        sources = [item for item in related_incidents(incident, RELATION_MERGED_FROM) if self._state.knows(item)]
        # An incident Vega made by merging incidents that version 1.0 ingested takes over their cases, and
        # with them the rule for those cases: what the incidents held before the upgrade is not sent now.
        inherited = max(
            (self._state.sent_before(item) for item in sources if self._state.has_earlier_case(item)),
            key=time_order,
            default="",
        )
        if not known and not handled_through and inherited:
            handled_through = inherited
        horizon = parse_iso_timestamp(handled_through) if handled_through else None
        stubs = self._all_stubs(incident)

        def already_in_case(stub: SingleJson) -> bool:
            if {signal_key(key) for key in record_alert_ids(stub)} & delivered:
                return True
            created = parse_iso_timestamp(str(stub.get("createdAt") or "")) if horizon else None
            return bool(horizon and (created is None or created <= horizon))

        pending = [stub for stub in stubs if not already_in_case(stub)]
        if stubs and not pending and not known and not sources and not horizon:
            # Every signal of this new incident was sent by version 1.0 on its own, before the incident existed.
            # Those alerts sit in cases of their own, so the incident still needs its case: they are sent again.
            delivered -= set(self._state.legacy_signals)
            pending = [stub for stub in stubs if not already_in_case(stub)]
        # The incident gets its case now: it has none from an earlier version, and none of an incident that was
        # merged into it.
        opens_case = not known and not handled_through and not sources
        # A case from version 1.0 holds that version's one alert for the incident itself, and none of the
        # signals the incident had before the upgrade: those are not sent, and they are not in the case.
        from_earlier_version = self._state.has_earlier_case(incident_id) or (
            not known and bool(handled_through) and not self._state.forgot(incident_id)
        )
        # Signals version 1.0 sent on their own sit in cases of their own. Only what this version sent for
        # the incident, or for an incident merged into it, is in the incident's case.
        sent_here = sum(1 for stub in stubs if {signal_key(key) for key in record_alert_ids(stub)} & in_this_case)
        elsewhere = sum(
            1
            for stub in stubs
            if {signal_key(key) for key in record_alert_ids(stub)} & (delivered - in_this_case)
            and not {signal_key(key) for key in record_alert_ids(stub)} & in_this_case
        )
        # A case that does not exist yet holds nothing.
        in_case = 0 if opens_case else sent_here if from_earlier_version else len(stubs) - len(pending) - elsewhere
        earlier_case = bool(handled_through) or from_earlier_version
        # One alert of version 1.0 for each incident it ingested that is part of this one.
        earlier_alerts = self._state.earlier_alerts(family) or (1 if earlier_case else 0)
        slots = self.max_alerts_in_case - in_case - earlier_alerts
        if not pending or slots <= 0:
            if known or pending or sources:
                self._state.remember(incident_id, changed_at, grouping, handled_through, sources, signals=len(stubs))
                if from_earlier_version:
                    self._state.note_earlier_case(incident_id)
            if opens_case and not stubs:
                self._log("info", "%s has no signals yet; its case opens with its first signal.", label)
            if pending:
                self._log(
                    "info",
                    "%s: the case holds %s signal(s), its limit; %s more stay in Vega.",
                    label,
                    in_case,
                    len(pending),
                )
            elif not known and handled_through:
                self._log("info", "%s already has a case from before %s; nothing new to add.", label, handled_through)
            return False
        selected = rank_signals(self._fetch_signals(pending, degraded=degraded), slots)
        events = self._fetch_events(selected, degraded=degraded)
        total = max(_signal_count(incident), len(stubs))
        in_case_after = in_case + len(selected)
        case_tags = collect_label_tags(incident, *selected)
        priority = case_priority(incident)
        for rank, signal in enumerate(selected, start=in_case + 1):
            lead = opens_case and signal is selected[0]
            signal_id = record_id(signal, ENTITY_TYPE_ALERT)
            packaged = dict(signal)
            packaged["alert_events"] = list(events.get(signal_id) or [])
            packaged = set_soar_meta(
                packaged,
                soar_alert_type=SOAR_ALERT_TYPE_ALERT,
                incident_id=incident_id,
                grouping_incident_id=grouping,
                incident_display_id=record_display_id(incident, ENTITY_TYPE_INCIDENT),
                incident_name=record_name(incident),
                incident_link=str(incident.get("link") or "").strip(),
                incident_severity=str(incident.get("severity") or "").strip().upper(),
                incident_verdict=str(incident.get("verdict") or "").strip().upper(),
                incident_investigation_status=str(incident.get("investigationStatus") or "").strip().upper(),
                incident_label_tags=record_label_tags(incident),
                case_title=incident_case_title(incident),
                case_description=build_case_description(incident, signals_shown=in_case_after, signals_total=total),
                case_tags=case_tags,
                case_priority=priority,
                signal_rank=rank,
                total_signals=total,
                signals_in_case=in_case_after,
                case_alert_limit=self.max_alerts_in_case,
                first_signal_of_incident=lead,
            )
            self._records.append((ENTITY_TYPE_ALERT, packaged))
        self._state.remember(incident_id, changed_at, grouping, handled_through, sources, signals=len(stubs))
        if from_earlier_version:
            self._state.note_earlier_case(incident_id)
        for signal in selected:
            self._state.mark_sent(incident_id, record_id(signal, ENTITY_TYPE_ALERT), changed_at)
        self._log(
            "info",
            "%s: sending %s signal alert(s); the case then holds %s of %s signal(s).",
            label,
            len(selected),
            in_case_after,
            total,
        )
        return True

    def _try_incident(self, incident: SingleJson, *, overdue: bool = False) -> str:
        """Handle one incident completely or not at all."""
        incident_id = record_id(incident, ENTITY_TYPE_INCIDENT)
        if self._deadline is not None and self._clock() + self._reserve >= self._deadline:
            return _STOP
        kept_records = len(self._records)
        kept_entry = self._state.incidents.get(incident_id)
        kept_entry = {**kept_entry, "s": list(kept_entry.get("s") or [])} if kept_entry else None
        # After several failed runs the incident goes in without its raw events rather than not at all.
        degraded = self._state.failures.get(incident_id, 0) >= _FAILURE_LIMIT
        try:
            asked_vega = self._handle_incident(incident, overdue=overdue, degraded=degraded)
        except _STOP_ERRORS as exc:
            self._restore(incident_id, kept_records, kept_entry)
            self._log("info", "Stopping this run early; the next run continues from here: %s", exc)
            return _STOP
        except Exception as exc:
            self._restore(incident_id, kept_records, kept_entry)
            if degraded:
                self._log(
                    "error",
                    "Vega incident %s kept failing, also without its raw events; it is skipped until it changes "
                    "again: %s",
                    incident_id,
                    exc,
                )
                self._state.failures.pop(incident_id, None)
                return _NOTHING_NEW
            self._log("error", "Vega incident %s failed; it is tried again on the next run: %s", incident_id, exc)
            self._failed_now.append(incident_id)
            return _FAILED
        self._state.failures.pop(incident_id, None)
        return _SENT if asked_vega else _NOTHING_NEW

    def _restore(self, incident_id: str, kept_records: int, kept_entry: SingleJson | None) -> None:
        del self._records[kept_records:]
        if kept_entry is None:
            self._state.incidents.pop(incident_id, None)
        else:
            self._state.incidents[incident_id] = kept_entry

    # ------------------------------------------------------------------ investigation hold

    def _held_statuses(self) -> list[str]:
        """The unfinished investigation states that the filter leaves out."""
        allowed = self.incident_filters["investigation_statuses"]
        return [] if allowed is None else [item for item in PENDING_INVESTIGATION_STATUSES if item not in allowed]

    def _holds_investigations(self) -> bool:
        return bool(self._held_statuses())

    def _overdue(self, incident: SingleJson) -> bool:
        """True for an incident the investigation filter holds back that goes in anyway: a critical one, and
        one that has waited the maximum."""
        if to_graphql_enum(str(incident.get("investigationStatus") or "").strip().upper()) not in self._held_statuses():
            return False
        if str(incident.get("severity") or "").strip().upper() == "CRITICAL":
            return True
        created = parse_iso_timestamp(str(incident.get("createdAt") or ""))
        return created is not None and self._now() - created >= timedelta(minutes=INVESTIGATION_MAX_WAIT_MINUTES)

    def _filters_key(self) -> str:
        return "|".join(
            f"{name}={'*' if allowed is None else ','.join(sorted(allowed))}"
            for name, allowed in sorted(self.incident_filters.items())
        )

    def _overdue_investigations(self) -> tuple[list[SingleJson], str]:
        """Incidents the investigation filter holds back that must go in anyway, and up to which creation time
        this looked.

        Critical incidents are never held, and no incident waits longer than
        the maximum, so a slow or stuck investigation cannot hide an incident
        from SecOps. An incident that changes is met in the feed, where the
        same rule applies (``_overdue``). What is left for this pass are the
        incidents that reach the maximum wait without changing: after the
        first pass, only those created since the pass before are asked for,
        not every held incident on every run.
        """
        now = self._now()
        oldest = now - timedelta(days=INVESTIGATION_HOLD_LOOKBACK_DAYS)
        origin = parse_iso_timestamp(self._state.origin_from)
        if origin is not None and origin > oldest:
            oldest = origin
        through = now - timedelta(minutes=INVESTIGATION_MAX_WAIT_MINUTES)
        configured = self.incident_filters["severities"]
        held = self._held_statuses()
        looked = (
            parse_iso_timestamp(self._state.hold_through) if self._state.hold_filters == self._filters_key() else None
        )
        found: list[SingleJson] = []
        if looked is not None:
            oldest = max(oldest, looked - timedelta(minutes=_HOLD_OVERLAP_MINUTES))
        elif configured is None or "CRITICAL" in configured:
            variables = self._filter_variables(investigation_statuses=held, severities=["CRITICAL"])
            variables["from"] = to_iso(oldest)
            found.extend(self.manager.get_incidents(variables, max_records=INVESTIGATION_HOLD_MAX_INCIDENTS, lean=True))
        if oldest < through:
            variables = self._filter_variables(investigation_statuses=held, severities=configured)
            variables.update({"from": to_iso(oldest), "to": to_iso(through)})
            found.extend(self.manager.get_incidents(variables, max_records=INVESTIGATION_HOLD_MAX_INCIDENTS, lean=True))
        unique: dict[str, SingleJson] = {}
        for incident in found:
            if isinstance(incident, dict) and record_id(incident, ENTITY_TYPE_INCIDENT):
                unique.setdefault(record_id(incident, ENTITY_TYPE_INCIDENT), incident)
        return list(unique.values()), to_iso(through)

    # ------------------------------------------------------------------ runs

    def preview(self, sample_limit: int = TEST_RUN_MAX_FETCH) -> SingleJson:
        """Count what a first run would read and package a few sample alerts. Nothing is saved."""
        self._state = ConnectorState()
        self._records = []
        start = self._state.start_position(self._now(), self.backfill_days, self.lookback_minutes)
        incidents = [
            incident
            for incident in self._fetch_feed_page(start.updated_from, 0, GRAPHQL_PAGE_SIZE)
            if user_status(incident) != MERGED_USER_STATUS
            and self._matches_filters(incident, overdue=self._overdue(incident))
        ]
        saved_events = self.max_events_in_alert
        self.max_events_in_alert = 0
        try:
            for incident in incidents:
                if len(self._records) >= sample_limit:
                    break
                self._handle_incident(incident)
        finally:
            self.max_events_in_alert = saved_events
        return {"incident_count": len(incidents), "records": self._records[:sample_limit]}

    def _walk(self, incidents: object, *, overdue: bool = False) -> tuple[bool, bool]:
        """Handle incidents in order. Returns whether the run must stop, and whether an incident failed.

        A failed incident does not end the run at once: the next one is
        tried, which tells an incident Vega cannot serve from a Vega outage.
        The position stays in front of the first failed incident either way.
        """
        blocked = False
        failed_in_a_row = 0
        for incident, after in incidents:
            if self.max_fetch is not None and len(self._records) >= self.max_fetch:
                return True, blocked
            if overdue and record_id(incident, ENTITY_TYPE_INCIDENT) in self._failed_now:
                blocked = True
                continue
            outcome = self._try_incident(incident, overdue=overdue)
            if outcome == _STOP:
                return True, blocked
            if outcome == _FAILED:
                blocked = True
                failed_in_a_row += 1
                if failed_in_a_row >= _OUTAGE_AFTER_FAILURES:
                    self._log("warn", "Several incidents failed in a row; this run stops and the next one tries again.")
                    return True, blocked
                continue
            failed_in_a_row = 0
            self._handled += 1
            self._sent += outcome == _SENT
            if not blocked and after is not None:
                # Kept as it is reached: a feed page that fails later in the run does not cost the place.
                self._reached = after
        return False, blocked

    def run(
        self,
        checkpoint: SingleJson | None = None,
        deadline_monotonic: float | None = None,
    ) -> SingleJson:
        """Read the incidents that changed since the last run and package their new signals.

        The saved position moves only past incidents that were handled
        completely, so a run that stops at its time limit, at a rate limit or
        on an error resumes at the same incident and sends nothing twice.
        """
        self._state = ConnectorState.load(checkpoint)
        self._records = []
        self._failed_now = []
        self._deadline = deadline_monotonic
        self.manager.deadline = deadline_monotonic
        if deadline_monotonic is not None:
            self._reserve = min(float(_INCIDENT_TIME_RESERVE), max(deadline_monotonic - self._clock(), 0.0) / 3)
        start = self._state.start_position(self._now(), self.backfill_days, self.lookback_minutes)
        self._reached = None
        self._handled = self._sent = 0
        incomplete = False
        try:
            stopped, incomplete = self._walk(read_changes(self._fetch_feed_page, start, GRAPHQL_PAGE_SIZE))
            incomplete = incomplete or stopped
            # Also after an incident failed: one incident Vega cannot serve must not keep the held ones out.
            if not stopped and self._holds_investigations():
                held, through = self._overdue_investigations()
                stopped, blocked = self._walk([(incident, None) for incident in held], overdue=True)
                incomplete = incomplete or stopped or blocked
                if not stopped and not blocked:
                    self._state.hold_through, self._state.hold_filters = through, self._filters_key()
        except _STOP_ERRORS as exc:
            incomplete = True
            self._log("info", "Stopping this run early; the next run continues from here: %s", exc)
        except Exception as exc:
            incomplete = True
            self._log(
                "error",
                "Reading Vega incidents failed; the next run continues from here: %s",
                format_user_facing_error(exc),
            )
        for incident_id in dict.fromkeys(self._failed_now):
            weight = _OWN_FAILURE if self._sent else 1
            self._state.failures[incident_id] = self._state.failures.get(incident_id, 0) + weight
        reached = self._reached
        floor = self._state.position or start
        if (
            reached
            and not reached.offset
            and not floor.offset
            and time_order(reached.updated_from)[:2] <= time_order(floor.updated_from)[:2]
        ):
            # The run stopped within the lookback. Saving that place would start the next run earlier still.
            reached = None
        position: FeedPosition = reached or self._state.position or start
        self._state.position = position
        dropped = self._state.prune()
        if dropped:
            self._log("info", "Connector memory is full; forgot the %s incident(s) that changed longest ago.", dropped)
        self._log(
            "info",
            "Read %s changed incident(s) from %s; %s alert(s) to send; next run reads from %s%s.",
            self._handled,
            start.updated_from,
            len(self._records),
            position.updated_from,
            " (this run stopped early)" if incomplete else "",
        )
        return {
            "records": self._records,
            "checkpoint": self._state.dump(),
            "fetched": len(self._records),
            "incomplete": incomplete,
        }
