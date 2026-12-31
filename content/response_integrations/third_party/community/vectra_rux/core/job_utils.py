"""Job orchestration helpers for the VectraRUX scheduled jobs.

Holds the Expire Inactive Detections and Clean Up Previous Alerts For Expired
Detections job logic, kept apart from the general-purpose helpers in UtilsManager.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from soar_sdk.SiemplifyUtils import convert_unixtime_to_datetime
from TIPCommon.types import SingleJson

from .case_utils import (
    get_all_open_cases,
    get_case_entities,
)
from .constants import (
    CASE_ALERT_REASON,
    CASE_DEFAULT_ENVIRONMENT,
    CASE_DEFAULT_PRODUCTNAME,
    CASE_STATUS_FILTER_OPEN,
    CLOSED_OR_EXPIRED_INVESTIGATION_STATUSES,
    INACTIVE_DETECTION_ALERT_ROOT_CAUSE,
    MAX_OPEN_CASES,
    MAX_RELATED_CASES_TO_INSPECT,
    OUTDATED_ALERT_ROOT_CAUSE,
)


def expire_inactive_detections(
    siemplify: Any,
    inactive_detection_ids: set[str],
    cases_last_success_timestamp: int,
    all_cases: bool,
    environments: list[str] = CASE_DEFAULT_ENVIRONMENT,
    product_names: list[str] = CASE_DEFAULT_PRODUCTNAME,
    max_cases: int = MAX_OPEN_CASES,
) -> int | None:
    """Job to close the alert(s) whose associated Vectra detection has gone inactive.

    Fetches at the fixed MAX_OPEN_CASES ceiling, then trims to `max_cases`
    before the expensive per-case loop, so the log shows the true backlog
    size even when it's larger than this run's processing budget.

    Returns:
        int | None: The highest modification_time_unix_time_in_ms seen among
        the cases that were actually processed (i.e. within the `max_cases`
        budget), for the caller to use as the next run's checkpoint. None if
        no case was successfully processed this run.
    """
    siemplify.LOGGER.info(
        f"Using checkpoint - {cases_last_success_timestamp}. Date time - "
        f"{convert_unixtime_to_datetime(cases_last_success_timestamp)} - to fetch open "
        f"cases (all_cases={all_cases}).",
    )
    open_cases = get_all_open_cases(siemplify, cases_last_success_timestamp, all_cases)
    siemplify.LOGGER.info(f"Fetched {len(open_cases)} open case(s).")

    cases_to_process = open_cases
    if len(open_cases) > max_cases:
        siemplify.LOGGER.info(f"Capping to {max_cases} case(s) (Max Cases To Process).")
        cases_to_process = open_cases[:max_cases]

    closed_alerts_count = 0
    skipped_cases_count = 0
    last_case_timestamp = None
    for o_case in cases_to_process:
        siemplify.LOGGER.info(f"processing case - {o_case}")
        try:
            entities = get_case_entities(siemplify, o_case)
            case_alerts_by_detection = get_case_alerts_by_detection_id(
                siemplify,
                entities,
                o_case,
                environments,
                product_names,
            )
        except Exception as e:
            skipped_cases_count += 1
            siemplify.LOGGER.error(f"Failed to process case {o_case}: {e}. Skipping.")
            continue

        last_case_timestamp = max(
            last_case_timestamp or 0,
            entities.get("modification_time") or entities.get("creation_time", 0),
        )

        for detection_id, alerts in case_alerts_by_detection.items():
            if detection_id not in inactive_detection_ids:
                continue

            for alert in alerts:
                alert_identifier = alert["identifier"]
                siemplify.LOGGER.info(
                    f"Detection {detection_id} is inactive on Vectra. "
                    f"Closing alert '{alert_identifier}' in case {o_case}.",
                )
                comment = (
                    f"Closing alert '{alert_identifier}' in case - {o_case} "
                    f"as the associated detection - {detection_id} is inactive on Vectra."
                )
                try:
                    siemplify.close_alert(
                        INACTIVE_DETECTION_ALERT_ROOT_CAUSE,
                        comment,
                        CASE_ALERT_REASON,
                        o_case,
                        alert_id=alert_identifier,
                    )
                    closed_alerts_count += 1
                except Exception as e:
                    siemplify.LOGGER.error(
                        f"Exception occured as alert - {alert_identifier} is already closed. "
                        "Hence, Skipping to closing this alert",
                    )
                    siemplify.LOGGER.error(f"Exception - {e}")

    siemplify.LOGGER.info(
        f"Total {closed_alerts_count} alerts closed. {skipped_cases_count} case(s) skipped due to errors.",
    )

    return last_case_timestamp


def get_case_alerts_by_detection_id(
    siemplify: Any,
    entities: SingleJson,
    o_case: str | int,
    environments: list[str],
    product_names: list[str],
) -> dict[str, list[SingleJson]]:
    """Maps each Vectra detection ID referenced by a case to the alert(s) the Detection
    Events Connector created for it.

    Args:
        entities (dict): The case object returned by `_get_case_by_id`.
        o_case (str): The case ID, used for logging.
        environments (list): Allowed environments.
        product_names (list): Allowed product/device names.

    Returns:
        dict: Mapping of detection_id (str) to a list of dicts, each with the alert's
        "identifier" (str) and "creation_time" (int).

    """
    detection_alerts = {}

    if entities.get("environment") not in environments:
        siemplify.LOGGER.info(
            f"Case - {o_case} does not fall under the environments - {environments}.",
        )
        return detection_alerts

    for alert in entities.get("cyber_alerts", []):
        if alert.get("additional_properties", {}).get("DeviceProduct") not in product_names:
            siemplify.LOGGER.info(
                f"Case - {o_case}, Alert - {alert.get('identifier')} does not fall under the Product names - "
                f"{product_names}.",
            )
            continue

        alert_identifier = alert.get("identifier")
        detection_ids = {
            str(event.get("additional_properties", {}).get("detection_id"))
            for event in alert.get("security_events", [])
            if event.get("additional_properties", {}).get("detection_id") is not None
        }

        if not detection_ids:
            siemplify.LOGGER.info(
                f"Case - {o_case}, Alert - {alert_identifier} has no detection_id.",
            )
            continue

        alert_entry = {
            "identifier": alert_identifier,
            "creation_time": alert.get("creation_time") or 0,
        }
        for detection_id in detection_ids:
            detection_alerts.setdefault(detection_id, []).append(alert_entry)

    return detection_alerts


def get_case_detection_alerts(
    siemplify: Any,
    entities: SingleJson,
    o_case: str | int,
    environments: list[str],
    product_names: list[str],
) -> dict[str, list[SingleJson]]:
    """Maps each Vectra detection_id referenced by a case to the alert(s) tied
    to it, carrying enough info to compare alerts for the same detection_id
    across different cases.

    Args:
        entities (dict): The case object returned by `_get_case_by_id`.
        o_case (str): The case ID the alerts belong to; stashed on each entry
            since callers compare alerts across multiple cases.
        environments (list): Allowed environments.
        product_names (list): Allowed product/device names.

    Returns:
        dict: Mapping of detection_id (str) to a list of dicts, each with
        "identifier" (str), "creation_time" (int), "investigation_status"
        (str, lowercased), "case_id" (str) and "name" (str, the CASE's own
        "title" field - confirmed via a live case to read
        "{RULE_GENERATOR}: {entity_uid}", e.g. "Vectra RUX: sgflutter-37".
        NOT the alert's own "name" field, which the platform stores as
        "{entity_uid}_{ticket_id}" for display uniqueness and is therefore
        unique per alert, not per entity - and NOT a "name" key on the case
        object, which doesn't exist).

    """
    detection_alerts = {}

    if entities.get("environment") not in environments:
        siemplify.LOGGER.info(
            f"Case {o_case} is in environment '{entities.get('environment')}', which "
            f"is outside the configured environments {environments}. Skipping this case.",
        )
        return detection_alerts

    for alert in entities.get("cyber_alerts", []):
        additional_properties = alert.get("additional_properties", {})
        if additional_properties.get("DeviceProduct") not in product_names:
            siemplify.LOGGER.info(
                f"Case {o_case}: alert {alert.get('identifier')} comes from a product "
                f"outside the configured products {product_names}. Skipping this alert.",
            )
            continue

        alert_identifier = alert.get("identifier")
        detection_ids = {
            str(event.get("additional_properties", {}).get("detection_id"))
            for event in alert.get("security_events", [])
            if event.get("additional_properties", {}).get("detection_id") is not None
        }

        if not detection_ids:
            siemplify.LOGGER.info(
                f"Case {o_case}: alert {alert_identifier} has no Vectra detection_id "
                f"on it. Skipping this alert.",
            )
            continue

        alert_entry = {
            "identifier": alert_identifier,
            "creation_time": alert.get("creation_time") or 0,
            "investigation_status": (
                additional_properties.get("investigation_status") or ""
            ).strip().lower(),
            "case_id": str(o_case),
            "name": entities.get("title") or "",
        }
        siemplify.LOGGER.info(
            f"Case {o_case}: alert {alert_identifier} belongs to detection(s) "
            f"{sorted(detection_ids, key=int)}, currently in investigation_status "
            f"'{alert_entry['investigation_status'] or 'unknown'}'.",
        )
        for detection_id in detection_ids:
            detection_alerts.setdefault(detection_id, []).append(alert_entry)

    return detection_alerts


def _is_already_closed_alert_error(exception: Exception) -> bool:
    """Whether `exception` is the platform's "You can not perform this action
    on a closed alert" rejection (errorCode 2000) from `close_alert`, as
    opposed to a genuine failure (permissions, network, etc.).

    Matched on the response body text rather than a typed exception class,
    since `close_alert` raises a generic HTTP error with no dedicated
    exception type for this case.
    """
    message = str(exception).lower()
    return "errorcode\":2000" in message or "on a closed alert" in message


def get_open_cases_by_case_name(
    siemplify: Any,
    case_name: str,
    environments: list[str],
    exclude_case_ids: set[str],
) -> list[SingleJson]:
    """Fetch every OPEN case sharing `case_name` - regardless of when it was
    created - so a detection_id's alert history sitting outside this job's
    configured time window is not missed when deciding whether its previous
    alerts are safe to close.

    Args:
        case_name (str): The case name to search for - the CASE's own name
            (shared by every alert filed under it), not an individual
            alert's name (which bakes in its detection_id/event_id and is
            therefore unique per alert, not per case).
        environments (list): Allowed environments.
        exclude_case_ids (set): Case IDs (str) already processed this run;
            skipped here to avoid reprocessing/double-counting.

    Returns:
        list of dict: Case objects (as returned by `_get_case_by_id`), not
        already in `exclude_case_ids`.

    """
    if not case_name:
        return []

    siemplify.LOGGER.info(
        f"Looking for other open cases named '{case_name}', so an earlier alert for "
        f"this detection sitting outside the fetch window isn't missed.",
    )
    try:
        cases = siemplify.get_cases_by_filter(
            case_names=[case_name],
            statuses=[CASE_STATUS_FILTER_OPEN],
            environments=environments,
        )
    except Exception as e:
        siemplify.LOGGER.error(
            f"Failed to search for open cases named '{case_name}': {e}",
        )
        return []

    candidate_ids = []
    historical_cases = []
    for case in cases or []:
        # `get_cases_by_filter` may return full case objects or bare case IDs
        # depending on SDK version - normalize to full case objects.
        case_id, case_details = (case.get("identifier"), case) if isinstance(case, dict) else (case, None)
        if case_id is None:
            continue
        candidate_ids.append(str(case_id))

        if str(case_id) in exclude_case_ids:
            continue

        if case_details is None:
            try:
                case_details = get_case_entities(siemplify, case_id)
            except Exception as e:
                siemplify.LOGGER.error(f"Failed to fetch case {case_id}: {e}")
                continue

        # The filter is queried moments before this check, so the case can have
        # closed in between (filter lag or a concurrent close elsewhere).
        # Guard against acting on stale data rather than trusting the filter.
        if case_details.get("status") != CASE_STATUS_FILTER_OPEN:
            siemplify.LOGGER.info(
                f"Case {case_id} matched the name search but has since closed. "
                f"Skipping it.",
            )
            continue

        historical_cases.append(case_details)

    if candidate_ids:
        siemplify.LOGGER.info(
            f"Found {len(candidate_ids)} case(s) named '{case_name}': {candidate_ids}. "
            f"{len(historical_cases)} of them are new to this run and will be "
            f"inspected; the rest are either already handled or no longer open.",
        )
    else:
        siemplify.LOGGER.info(f"No open cases found named '{case_name}'.")

    return historical_cases


@dataclass(slots=True)
class CaseCleanupContext:
    """Shared state for one run of `close_previous_alerts_for_expired_detections`.

    Bundles the run configuration (`siemplify`, `environments`,
    `product_names`) with the state that is built up and mutated across the
    whole run, so the helpers below don't each have to thread it through as
    separate arguments.

    Attributes:
        siemplify: The SiemplifyJob instance.
        environments: Environments to restrict case lookups to.
        product_names: Product names to restrict alert lookups to.
        detection_alerts_map: detection_id -> list of alert entries (see
            `get_case_detection_alerts`), across every case seen this run.
        processed_case_ids: Case IDs (str) already fully extracted this run.
            A case in here is never fetched again, even if rediscovered by a
            later case-name lookup.
        historical_cases_cache: case_name -> list of case dicts. Memoizes
            `get_open_cases_by_case_name`, since several detection_ids can
            share a case_name and would otherwise repeat the same API call.
            Reuse is safe as `processed_case_ids` grows, since each cached
            case is still checked against it before being used.
        related_cases_inspected: How many historical cases have been fully
            inspected so far this run (counted against
            MAX_RELATED_CASES_TO_INSPECT). `get_cases_by_filter` has no
            server-side max_results, so a single case_name could otherwise
            match an unbounded number of cases; the rest are left for a later
            run once the cap is hit.
        budget_exhausted_logged: Whether the "limit reached" message has
            already been logged, so it is only logged once per run.

    """

    siemplify: Any
    environments: list[str]
    product_names: list[str]
    detection_alerts_map: dict[str, list[SingleJson]] = field(default_factory=dict)
    processed_case_ids: set[str] = field(default_factory=set)
    historical_cases_cache: dict[str, list[SingleJson]] = field(default_factory=dict)
    related_cases_inspected: int = 0
    budget_exhausted_logged: bool = False

    def add_alerts(self, case_alerts: dict[str, list[SingleJson]]) -> None:
        """Fold one case's detection_id -> alerts into `detection_alerts_map`."""
        for detection_id, alerts in case_alerts.items():
            self.detection_alerts_map.setdefault(detection_id, []).extend(alerts)

    def has_related_cases_budget(self) -> bool:
        """Whether more historical cases may still be inspected this run.

        Logs once, the first time the budget is found to be exhausted.
        """
        if self.related_cases_inspected < MAX_RELATED_CASES_TO_INSPECT:
            return True

        if not self.budget_exhausted_logged:
            self.siemplify.LOGGER.info(
                f"Reached the limit of {MAX_RELATED_CASES_TO_INSPECT} older case(s) "
                f"inspected in one run. Any remaining older cases will be picked up "
                f"on a later run.",
            )
            self.budget_exhausted_logged = True
        return False

    def process_case(self, case_id: str | int) -> int | None:
        """Fetch one case and fold its own detection_id -> alerts into the map.

        Marks `case_id` as processed itself, so a later case-name lookup (see
        `expand_terminal_detections_to_related_cases`) can never re-discover
        this same case as one of its own results.

        Returns:
            int | None: The case's modification/creation time, for the
            caller's checkpoint. None if the case couldn't be fetched.

        """
        try:
            case_details = get_case_entities(self.siemplify, case_id)
            case_detection_alerts = get_case_detection_alerts(
                self.siemplify,
                case_details,
                case_id,
                self.environments,
                self.product_names,
            )
        except Exception as e:
            self.siemplify.LOGGER.error(f"Failed to process case {case_id}: {e}. Skipping.")
            return None

        self.processed_case_ids.add(str(case_id))
        self.add_alerts(case_detection_alerts)

        return case_details.get("modification_time") or case_details.get("creation_time", 0)

    def pull_in_historical_alerts(self, case_name: str) -> None:
        """Fetch every OPEN case sharing `case_name` and fold ALL of its alerts in.

        Folds every detection_id(s) -> alerts of those cases into
        `detection_alerts_map` - not just the detection_id that triggered this
        lookup - so an earlier alert sitting outside this run's time window is
        not missed.

        A case can hold alerts for several detection_ids that share the same
        entity (and therefore the same case_name). Pulling only the one
        detection_id being searched for would still let the case be marked
        fully processed - so any OTHER detection_id in that same case would
        never get a chance to see it again, silently losing its alerts. Doing
        a full extraction every time a case is touched means marking it
        processed is always safe.

        Stops early once `has_related_cases_budget()` is False; the remaining
        cases are left for a later run.
        """
        if not self.has_related_cases_budget():
            return

        if case_name not in self.historical_cases_cache:
            self.historical_cases_cache[case_name] = get_open_cases_by_case_name(
                self.siemplify,
                case_name,
                self.environments,
                self.processed_case_ids,
            )

        for historical_case in self.historical_cases_cache[case_name]:
            historical_case_id = historical_case.get("identifier")
            if historical_case_id is None or str(historical_case_id) in self.processed_case_ids:
                continue

            if not self.has_related_cases_budget():
                break

            self.processed_case_ids.add(str(historical_case_id))
            self.related_cases_inspected += 1

            historical_case_alerts = get_case_detection_alerts(
                self.siemplify,
                historical_case,
                historical_case_id,
                self.environments,
                self.product_names,
            )
            if historical_case_alerts:
                total_alerts = sum(len(alerts) for alerts in historical_case_alerts.values())
                self.siemplify.LOGGER.info(
                    f"Found {total_alerts} earlier alert(s) for {len(historical_case_alerts)} "
                    f"detection(s) in older case {historical_case_id} (also named "
                    f"'{case_name}').",
                )
            self.add_alerts(historical_case_alerts)

    def expand_terminal_detections_to_related_cases(self) -> None:
        """Look past the fetch window for detections that already look terminal.

        For every detection_id whose most-recently-created known alert already
        looks closed/expired, look for that detection's other OPEN cases by
        name, so an earlier alert sitting outside the window isn't missed when
        the closing decision is made.

        Only detections that already look terminal (based on the alerts found
        in this run's in-window cases) are expanded. A detection still in
        progress has nothing to close yet, so searching for its other cases
        would be a wasted API call - and would burn the related-cases budget
        that a genuinely terminal detection elsewhere might need.

        Names are collected into a snapshot set before any expansion runs,
        since `pull_in_historical_alerts` mutates `detection_alerts_map` in
        place - iterating the dict directly while it grows would raise
        "dictionary changed size during iteration".
        """
        case_names_to_search = set()
        for alerts in self.detection_alerts_map.values():
            sorted_alerts = sorted(alerts, key=lambda alert: alert["creation_time"])
            latest_alert = sorted_alerts[-1]
            if latest_alert["investigation_status"] not in CLOSED_OR_EXPIRED_INVESTIGATION_STATUSES:
                continue
            case_name = next(
                (alert["name"] for alert in alerts if alert.get("name")),
                None,
            )
            if case_name:
                case_names_to_search.add(case_name)

        if not case_names_to_search:
            self.siemplify.LOGGER.info(
                "None of this run's detections have a closed/expired alert yet, so there "
                "is nothing to look up in older cases.",
            )
            return

        self.siemplify.LOGGER.info(
            f"Some detections already look closed/expired, spanning {len(case_names_to_search)} "
            f"distinct case name(s). Checking each of those names for earlier alerts sitting "
            f"in older cases.",
        )
        for case_name in sorted(case_names_to_search):
            self.pull_in_historical_alerts(case_name)


def close_previous_alerts_for_expired_detections(
    siemplify: Any,
    cases_last_success_timestamp: int,
    all_cases: bool,
    environments: list[str] = CASE_DEFAULT_ENVIRONMENT,
    product_names: list[str] = CASE_DEFAULT_PRODUCTNAME,
    max_cases: int = MAX_OPEN_CASES,
) -> tuple[int | None, int]:
    """Job to close every previous alert for a Vectra detection_id - across
    whichever cases they landed in - once the most recently created alert for
    that detection_id has an investigation_status of "closed" or "expired".

    Alerts are grouped by detection_id across all open cases processed this
    run - not just within a single case - since the same detection_id can end
    up spread across separate cases (e.g. an earlier case for that
    detection_id was closed and a later event opened a new one).

    Also looks past the configured time window: once every in-window case is
    processed, each detection_id whose latest known alert already looks
    closed/expired has every OTHER OPEN case sharing that detection_id's case
    name (the connector names a case after its alert) fetched regardless of
    age, so an earlier alert for the same detection_id is not missed just
    because its case falls outside the window. See
    `CaseCleanupContext.expand_terminal_detections_to_related_cases`.

    Fetches at the fixed MAX_OPEN_CASES ceiling, then trims to `max_cases`
    before the expensive per-case loop, so the log shows the true backlog
    size even when it's larger than this run's processing budget.

    Returns:
        tuple[int | None, int]: The highest modification_time seen among the
        cases that were actually processed (i.e. within the `max_cases`
        budget) - None if no case was successfully processed this run - and
        the count of alerts that failed to close, for the caller to decide
        whether to surface this run as failed.

    """
    siemplify.LOGGER.info(
        f"Looking for open cases updated since "
        f"{convert_unixtime_to_datetime(cases_last_success_timestamp)}.",
    )
    open_cases = get_all_open_cases(siemplify, cases_last_success_timestamp, all_cases)
    siemplify.LOGGER.info(f"Found {len(open_cases)} open case(s) to review.")

    cases_to_process = open_cases
    if len(open_cases) > max_cases:
        siemplify.LOGGER.info(
            f"That's more than the 'Max Cases To Process' limit of {max_cases}, so "
            f"only the first {max_cases} will be reviewed this run; the rest will be "
            f"picked up on a later run.",
        )
        cases_to_process = open_cases[:max_cases]

    # Step 1: build a map of detection_id -> alerts across ALL processed
    # cases, so the "latest alert" for a detection_id is found wherever it
    # landed, not just within a single case.
    context = CaseCleanupContext(siemplify, environments, product_names)
    skipped_cases_count = 0
    last_case_timestamp = None
    for o_case in cases_to_process:
        if str(o_case) in context.processed_case_ids:
            # Already fully extracted via an earlier case-name lookup this run.
            siemplify.LOGGER.info(
                f"Case {o_case} was already reviewed earlier in this run. Skipping.",
            )
            continue

        siemplify.LOGGER.info(f"Reviewing case {o_case}.")
        case_timestamp = context.process_case(o_case)
        if case_timestamp is None:
            skipped_cases_count += 1
            continue

        last_case_timestamp = max(last_case_timestamp or 0, case_timestamp)

    context.expand_terminal_detections_to_related_cases()
    detection_alerts_map = context.detection_alerts_map

    cross_case_detection_ids = sorted(
        (
            detection_id
            for detection_id, alerts in detection_alerts_map.items()
            if len({alert["case_id"] for alert in alerts}) > 1
        ),
        key=int,
    )
    siemplify.LOGGER.info(
        f"Found {len(detection_alerts_map)} detection(s) with alerts in this run's "
        f"cases; {len(cross_case_detection_ids)} of them have alerts spread across "
        f"more than one case: {cross_case_detection_ids}.",
    )

    # Step 2: for each detection_id with 2+ alerts, check whether the most
    # recently created one is closed/expired, and if so close the rest,
    # wherever they landed.
    closed_alerts_count = 0
    already_closed_alerts_count = 0
    failed_alerts_count = 0
    for detection_id, alerts in detection_alerts_map.items():
        if len(alerts) < 2:
            continue

        involved_case_ids = sorted({alert["case_id"] for alert in alerts}, key=int)
        siemplify.LOGGER.info(
            f"Detection {detection_id} has {len(alerts)} alert(s) across "
            f"{len(involved_case_ids)} case(s): {involved_case_ids}. Checking whether "
            f"the most recent one is closed/expired on Vectra.",
        )

        sorted_alerts = sorted(alerts, key=lambda alert: alert["creation_time"])
        latest_alert, previous_alerts = sorted_alerts[-1], sorted_alerts[:-1]

        if latest_alert["investigation_status"] not in CLOSED_OR_EXPIRED_INVESTIGATION_STATUSES:
            siemplify.LOGGER.info(
                f"Detection {detection_id}'s most recent alert (case "
                f"{latest_alert['case_id']}) is still '{latest_alert['investigation_status'] or 'unknown'}' "
                f"on Vectra, so its older alerts are left open.",
            )
            continue

        siemplify.LOGGER.info(
            f"Detection {detection_id}'s most recent alert (case "
            f"{latest_alert['case_id']}) is '{latest_alert['investigation_status']}' on "
            f"Vectra. Closing its {len(previous_alerts)} older alert(s), spread across "
            f"{len({alert['case_id'] for alert in previous_alerts})} case(s).",
        )

        for alert in previous_alerts:
            case_id, alert_identifier = alert["case_id"], alert["identifier"]
            comment = (
                f"Closing alert '{alert_identifier}' in case - {case_id} as the latest "
                f"alert '{latest_alert['identifier']}' in case - {latest_alert['case_id']} "
                f"for detection - {detection_id} has investigation_status "
                f"'{latest_alert['investigation_status']}'."
            )
            try:
                siemplify.close_alert(
                    OUTDATED_ALERT_ROOT_CAUSE,
                    comment,
                    CASE_ALERT_REASON,
                    case_id,
                    alert_id=alert_identifier,
                )
                closed_alerts_count += 1
            except Exception as e:
                if _is_already_closed_alert_error(e):
                    already_closed_alerts_count += 1
                    siemplify.LOGGER.info(
                        f"Alert '{alert_identifier}' in case {case_id} was already "
                        f"closed - nothing more to do here.",
                    )
                    continue

                failed_alerts_count += 1
                siemplify.LOGGER.error(
                    f"Could not close alert '{alert_identifier}' in case {case_id}: {e}",
                )
                try:
                    siemplify.add_comment(
                        "Failed to auto-close this alert as outdated - see job logs "
                        "for details.",
                        case_id,
                        alert_identifier=alert_identifier,
                    )
                except Exception as comment_error:
                    siemplify.LOGGER.error(
                        f"Also could not leave a comment on alert '{alert_identifier}' "
                        f"in case {case_id} explaining the failure: {comment_error}",
                    )

    siemplify.LOGGER.info(
        f"Done. {closed_alerts_count} alert(s) closed, {already_closed_alerts_count} "
        f"were already closed, {failed_alerts_count} failed to close, and "
        f"{skipped_cases_count} case(s) were skipped due to errors.",
    )

    return last_case_timestamp, failed_alerts_count
