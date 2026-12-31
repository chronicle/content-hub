"""Case and job-state helpers for the VectraRUX scheduled jobs.

Timestamp persistence, open-case lookup, empty-case cleanup and duplicate-alert
detection, split out of UtilsManager to keep that module focused on shared utilities.
"""
from __future__ import annotations

import datetime
import json
from typing import Any

from soar_sdk.SiemplifyUtils import (
    convert_datetime_to_unix_time,
    convert_string_to_unix_time,
    convert_unixtime_to_datetime,
    unix_now,
    utc_now,
)
from TIPCommon.types import SingleJson

from .constants import (
    ALERT_ROOT_CAUSE,
    CASE_ALERT_REASON,
    CASE_DEFAULT_ENVIRONMENT,
    CASE_DEFAULT_PRODUCTNAME,
    CASE_ROOT_CAUSE,
    CASE_STATUS,
    CASES_TIMESTAMP_DB_KEY,
    DATETIME_FORMAT,
    MAX_OPEN_CASES,
    NUM_OF_MILLI_IN_SEC,
    UNIX_FORMAT,
)
from .VectraRUXExceptions import VectraRUXException


def get_last_success_time_for_job(
    siemplify: Any,
    offset_with_metric: dict[str, int],
    time_format: str = DATETIME_FORMAT,
    print_value: bool = True,
    microtime: bool = False,
    timestamp_key: str = CASES_TIMESTAMP_DB_KEY,
) -> int | datetime.datetime:
    # Fetch the last run timestamp
    last_run_timestamp = fetch_timestamp_for_job(
        siemplify,
        timestamp_key,
        datetime_format=True,
    )
    offset = datetime.timedelta(**offset_with_metric)
    current_time = utc_now()

    # Calculate the result based on the offset
    datetime_result = (
        current_time - offset
        if current_time - last_run_timestamp > offset
        else last_run_timestamp
    )

    # Convert result to Unix time
    unix_result = convert_datetime_to_unix_time(datetime_result)
    unix_result = (
        unix_result if not microtime else int(unix_result / NUM_OF_MILLI_IN_SEC)
    )

    if print_value:
        siemplify.LOGGER.info(
            f"Last success time. Date time:{datetime_result}.",
        )

    return unix_result if time_format == UNIX_FORMAT else datetime_result


def save_timestamp_for_job(
    siemplify: Any,
    new_timestamp: int | datetime.datetime | None = None,
    timestamp_key: str = CASES_TIMESTAMP_DB_KEY,
) -> None:
    if new_timestamp is None:
        new_timestamp = unix_now()

    if isinstance(new_timestamp, datetime.datetime):
        new_timestamp = convert_datetime_to_unix_time(new_timestamp)

    try:
        siemplify.set_scoped_job_context_property(
            property_key=timestamp_key,
            property_value=json.dumps(new_timestamp),
        )
    except Exception as e:
        raise VectraRUXException(f"Failed saving timestamps to db, ERROR: {e}")


def fetch_timestamp_for_job(
    siemplify: Any,
    timestamp_key: str = CASES_TIMESTAMP_DB_KEY,
    datetime_format: bool = False,
) -> int | datetime.datetime:
    try:
        last_run_time = siemplify.get_scoped_job_context_property(
            property_key=timestamp_key,
        )
    except Exception as e:
        raise VectraRUXException(
            f"Failed reading timestamps from db, ERROR: {e}",
        )

    if last_run_time is None:
        last_run_time = 0
    try:
        last_run_time = int(last_run_time)
    except Exception:
        last_run_time = convert_string_to_unix_time(last_run_time)

    if datetime_format:
        last_run_time = convert_unixtime_to_datetime(last_run_time)
    else:
        last_run_time = int(last_run_time)

    return last_run_time


def clear_empty_cases(
    siemplify: Any,
    cases_last_success_timestamp: int,
    all_cases: bool,
    environments: list[str] = CASE_DEFAULT_ENVIRONMENT,
    product_names: list[str] = CASE_DEFAULT_PRODUCTNAME,
) -> None:
    """Job to clear empty cases from Siemplify SOAR."""
    # Step 1: Fetch all open cases
    open_cases = get_all_open_cases(siemplify, cases_last_success_timestamp, all_cases)
    siemplify.LOGGER.info(f"Total {len(open_cases)} cases are open")
    case_dict = {}
    # Step 2: Iterate through each case
    for o_case in open_cases:
        # Get the entity and associated detections for the case
        siemplify.LOGGER.info(f"processing case - {o_case}")
        entities = get_case_entities(siemplify, o_case)
        alert_detection_list = get_case_detections(
            siemplify,
            entities,
            o_case,
            environments,
            product_names,
        )
        if alert_detection_list:
            case_dict[str(o_case)] = alert_detection_list

    if open_cases:
        # Run the function for findings duplicate and close those cases
        siemplify.LOGGER.info(
            f"A total of {len(case_dict)} open cases will be processed.",
        )
        find_identical_alerts(siemplify, case_dict)


# Supporting functions
def get_all_open_cases(
    siemplify: Any,
    cases_last_success_timestamp: int,
    all_cases: bool,
    max_cases: int = MAX_OPEN_CASES,
) -> list[Any]:
    """Fetch all open cases from Siemplify.

    Filters on start_time OR update_time, not start_time alone: a case can
    have been created long before `cases_last_success_timestamp` and still
    be exactly what a caller needs to catch, if it just received a fresh
    alert (which bumps its update_time, not its start_time). Filtering on
    start_time alone would leave such a case unfetched no matter how
    recently it changed.

    Returns:
        list of dict: List of cases with basic information (case_id, etc.).

    """
    if all_cases:
        siemplify.LOGGER.info("Fetching every open case, regardless of when it last changed.")
        open_cases = siemplify.get_cases_ids_by_filter(
            status=CASE_STATUS,
            max_results=max_cases,
            start_time_from_unix_time_in_ms=1,
            operator="OR",
            sort_by="UPDATE_TIME",
            sort_order="ASC",
        )
    else:
        siemplify.LOGGER.info(
            f"Fetching open cases created or updated since "
            f"{convert_unixtime_to_datetime(cases_last_success_timestamp)}.",
        )
        open_cases = siemplify.get_cases_ids_by_filter(
            status=CASE_STATUS,
            max_results=max_cases,
            start_time_from_unix_time_in_ms=cases_last_success_timestamp,
            update_time_from_unix_time_in_ms=cases_last_success_timestamp,
            operator="OR",
            sort_by="UPDATE_TIME",
            sort_order="ASC",
        )

    if open_cases and len(open_cases) >= max_cases:
        siemplify.LOGGER.error(
            f"There are at least {max_cases} open case(s) matching this fetch, which "
            f"is the fetch limit - some open cases were not fetched this run and will "
            f"be picked up on a later run.",
        )
    return open_cases


def get_case_entities(siemplify: Any, case_id: str | int) -> SingleJson:
    """Fetch all entities associated with a given case.

    Args:
        case_id (str): The unique ID of the case.

    Returns:
        list of dict: List of entities in the case (entity_id, entity_name, etc.).

    """
    return siemplify._get_case_by_id(case_id)


def get_case_detections(
    siemplify: Any,
    entities: SingleJson,
    o_case: str | int,
    environments: list[str],
    product_names: list[str],
) -> dict[str, list[str]]:
    """Fetch all detections associated with a given case.

    Args:
        case_id (str): The unique ID of the case.

    Returns:
        list of dict: List of detections associated with the case.

    """
    detections = {}

    if entities.get("environment") not in environments:
        siemplify.LOGGER.info(
            f"Case - {o_case} does not fall under the environments - {environments}.",
        )
        return detections

    sorted_alerts = alerts = entities.get("cyber_alerts", [])
    try:
        if alerts and len(alerts) > 1:
            # Sorting alerts by their creation_time. Here, We observe this time is ingestion time
            siemplify.LOGGER.info("Sorting alerts list by their creation_time")
            sorted_alerts = sorted(alerts, key=lambda alert: alert["creation_time"])
    except KeyError as e:
        siemplify.LOGGER.info(
            f"Case - {o_case} alerts does not contains 'creation_time' in list. Hence, skipping to sort.",
        )
        siemplify.LOGGER.error(f"Exception - {e}")

    for alert in sorted_alerts:
        security_events = alert.get("security_events", [])
        events_id_list = []
        if alert.get("additional_properties", {}).get("DeviceProduct") in product_names:
            for event in security_events:
                if event.get("additional_properties", {}).get("id"):
                    events_id_list.append(
                        event.get("additional_properties", {}).get("id"),
                    )
                else:
                    siemplify.LOGGER.info(
                        f"Case - {o_case}, Alert - {alert.get('identifier')} has no detections.",
                    )
            if events_id_list:
                detections[alert.get("identifier")] = list(set(events_id_list))
        else:
            siemplify.LOGGER.info(
                f"Case - {o_case}, Alert - {alert.get('identifier')} does not fall under the Product names - "
                f"{product_names}.",
            )
            break
    return detections


def find_identical_alerts(siemplify: Any, cases: dict[str, dict[str, list[str]]]) -> None:
    """Finds identical alerts and determines which cases/alerts to remove based on the provided logic,
    while ignoring previously closed cases and alerts.

    Args:
        cases (dict): Dictionary of cases with their alerts and event IDs.

    Example structure:
    {
        'case_1': {'Alert1': ['2', '1']},
        'case_2': {'Alert2': ['2', '1', '4']},
        'case_3': {'Alert3': ['1'], 'Alert4': ['5', '8']},
        'case_4': {'Alert5': ['1']}
    }

    Returns:
        None: Prints the operations performed and calls the necessary functions.

    """
    closed_cases_count = 0
    closed_alerts_count = 0

    def close_case_as_not_malicious(case_id: str, comment: str, alert_name: str) -> int:
        """Closes the specified case as not malicious.

        Args:
            case_id (str): The ID of the case to close.
            alert_name (str): The name/identifier of the alert to remove.
            comment (str): commennt of the alert to remove.

        Returns:
            closed_alert_count (int): Alert close success or failure count

        """
        try:
            closed_case_count = 0
            siemplify.LOGGER.info(f"Closing case {case_id}")
            closed_cases.add(case_id)  # Mark the case as closed
            siemplify.close_case(
                CASE_ROOT_CAUSE,
                comment,
                CASE_ALERT_REASON,
                case_id,
                alert_identifier=alert_name,
            )
            closed_case_count += 1
        except Exception as e:
            siemplify.LOGGER.error(f"Exception - {e}")
            siemplify.LOGGER.error(
                f"Exception occured as case - {case_id} is already closed. Hence, Skipping to closing this case",
            )
        return closed_case_count

    def remove_alert_from_case(case_id: str, alert_name: str, comment: str) -> int:
        """Removes a specific alert from a case without closing the case.

        Args:
            case_id (str): The ID of the case.
            alert_name (str): The name/identifier of the alert to remove.
            comment (str): commennt of the alert to remove.

        Returns:
            closed_alert_count (int): Alert close success or failure count

        """
        try:
            closed_alert_count = 0
            siemplify.LOGGER.info(f"Closing alert '{alert_name}' from case {case_id}")
            closed_alerts.add((case_id, alert_name))  # Mark the alert as removed
            siemplify.close_alert(
                ALERT_ROOT_CAUSE,
                comment,
                CASE_ALERT_REASON,
                case_id,
                alert_id=alert_name,
            )
            closed_alert_count += 1
        except Exception as e:
            siemplify.LOGGER.error(f"Exception - {e}")
            siemplify.LOGGER.error(
                f"Exception occured as alert - {alert_name} is already closed. Hence, Skipping to closing this alert",
            )
        return closed_alert_count

    # Step 1: Sort cases by their IDs
    sorted_cases = sorted(
        cases.items(),
        key=lambda x: int(x[0]),
    )  # Sort by case IDs numerically

    # Step 2: Create a map of event IDs to cases and alerts for easier lookup
    event_map = {}
    for case_id, alerts in sorted_cases:
        for alert_name, event_ids in alerts.items():
            for event_id in event_ids:
                if event_id not in event_map:
                    event_map[event_id] = []
                event_map[event_id].append(
                    {"case_id": case_id, "alert_name": alert_name},
                )

    # Keep track of closed cases and removed alerts
    closed_cases = set()
    closed_alerts = set()

    # Step 3: Process each case to determine if it should be closed or alerts removed
    for case_id, alerts in sorted_cases:
        if case_id in closed_cases:
            continue  # Skip already closed cases

        for alert_name, event_ids in alerts.items():
            if (case_id, alert_name) in closed_alerts:
                continue  # Skip already removed alerts

            # Check if all event IDs in this alert are present in non-closed cases/alerts
            identical_alerts = [
                mapping
                for event_id in event_ids
                for mapping in event_map[event_id]
                if mapping["case_id"] != case_id or mapping["alert_name"] != alert_name
                if mapping["case_id"] not in closed_cases
                and (mapping["case_id"], mapping["alert_name"]) not in closed_alerts
            ]

            alert_name_counts = {}
            for alert in identical_alerts:
                name = alert["alert_name"]
                if name in alert_name_counts:
                    alert_name_counts[name] += 1
                else:
                    alert_name_counts[name] = 1

            # Get the count of the target alert
            target_count = len(event_ids)

            # Check if the target alert's count is greater than or equal to others
            proceed = False
            for name, count in alert_name_counts.items():
                if target_count == count:
                    proceed = True
                    break
            if proceed:
                # Case should be closed if all alerts and their event IDs are duplicated in different case
                case_alert_dict = {alert["case_id"] for alert in identical_alerts}
                if len(case_alert_dict) >= 1 and case_id not in case_alert_dict:
                    siemplify.LOGGER.info(
                        f"Case {case_id} can be closed; identical alerts found: {identical_alerts}",
                    )
                    comment = f"Closing case - {case_id} as identical alerts found: {identical_alerts}"
                    closed_cases_count += close_case_as_not_malicious(
                        case_id,
                        comment,
                        alert_name,
                    )
                    break  # Move to the next case
                # Remove only specific alerts that are fully duplicated
                if identical_alerts:
                    siemplify.LOGGER.info(
                        f"Alert '{alert_name}' in case {case_id} can be removed; duplicate events: {identical_alerts}",
                    )
                    comment = (
                        f"Closing Alert - '{alert_name}' from case - {case_id} as it is duplicate events found: "
                        f"{identical_alerts}"
                    )
                    closed_alerts_count += remove_alert_from_case(
                        case_id,
                        alert_name,
                        comment,
                    )
            else:
                siemplify.LOGGER.info(
                    f"Alert '{alert_name}' in case {case_id} can not be removed as it contains more events then "
                    f"other alerts in same or other identical case",
                )

    siemplify.LOGGER.info(f"Total {closed_cases_count} cases closed")
    siemplify.LOGGER.info(f"Total {closed_alerts_count} alerts closed")
