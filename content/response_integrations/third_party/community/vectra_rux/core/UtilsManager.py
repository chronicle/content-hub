from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
from collections.abc import Callable
from typing import Any

from .constants import (
    ADD_NOTE_API_NAME,
    ALERT_ROOT_CAUSE,
    ASSIGN_ENTITY_API_NAME,
    ASSIGNMENT_API_NAME,
    LIST_ASSIGNMENTS_API_NAME,
    CASE_ALERT_REASON,
    CASE_DEFAULT_ENVIRONMENT,
    CASE_DEFAULT_PRODUCTNAME,
    CASE_ROOT_CAUSE,
    CASE_STATUS,
    CASES_TIMESTAMP_DB_KEY,
    CLOSE_DETECTIONS_API_NAME,
    DATETIME_FORMAT,
    DEFAULT_EXPIRY_SECONDS,
    DESCRIBE_DETECTION_API_NAME,
    DESCRIBE_ENTITY_API_NAME,
    DETECTION_ALERT_ID_PREFIX,
    DOWNLOAD_PCAP_API_NAME,
    EXPIRES_IN_KEY,
    GET_INVESTIGATION_RESULTS_API_NAME,
    INTEGRATION_NAME,
    LIST_DETECTIONS_API_NAME,
    LIST_ENTITIES_API_NAME,
    LIST_ENTITY_API_NAME,
    LIST_ENTITY_DETECTIONS_API_NAME,
    LIST_ENTITY_NOTES_API_NAME,
    LIST_GROUPS_API_NAME,
    LIST_TAGS_API_NAME,
    LIST_USERS_API_NAME,
    MAX_OPEN_CASES,
    NUM_OF_MILLI_IN_SEC,
    OPEN_DETECTIONS_API_NAME,
    QUERY_INVESTIGATION_API_NAME,
    REMOVE_NOTE_API_NAME,
    SET_DETECTION_STATUS_API_NAME,
    SET_DETECTION_TICKET_API_NAME,
    SET_ENTITY_TICKET_API_NAME,
    SET_ENTITY_UNRESOLVED_PRIORITY_API_NAME,
    TAGGING_API_NAME,
    TOKEN_EXPIRY_BUFFER_SECONDS,
    UNIX_FORMAT,
    UPDATE_ASSIGNMENT_API_NAME,
    UPDATE_ENTITY_NOTE_API_NAME,
    UPDATE_GROUP_MEMBERS_API_NAME,
)
from soar_sdk.SiemplifyUtils import (
    convert_datetime_to_unix_time,
    convert_string_to_unix_time,
    convert_unixtime_to_datetime,
    unix_now,
    utc_now,
)
from .VectraRUXExceptions import (
    BadRequestException,
    InternalSeverError,
    InvalidIntegerException,
    ItemNotFoundException,
    LongURIException,
    RequestEntityTooLargeException,
    UnauthorizeException,
    UserNotPermittedException,
    VectraRUXException,
)


def get_integration_params(siemplify: Any) -> tuple[str, str, str]:
    """Extracts the common integration configuration parameters.

    Args:
        siemplify (SiemplifyAction): The SiemplifyAction object.

    Returns:
        tuple: A tuple of (api_root, client_id, client_secret).

    """
    api_root = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME,
        param_name="API Root",
        input_type=str,
        is_mandatory=True,
    )
    client_id = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME,
        param_name="Client ID",
        input_type=str,
        is_mandatory=True,
    )
    client_secret = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME,
        param_name="Client Secret",
        print_value=False,
        is_mandatory=True,
    )
    return api_root, client_id, client_secret


def compute_expiry(response: dict[str, Any]) -> int:
    """Calculate token expiration time from OAuth response.

    Args:
        response (dict): OAuth token response dictionary containing 'expires_in' field.

    Returns:
        int: Expiration time in milliseconds since epoch.

    """
    now_ms = unix_now()
    expires_in = response.get(EXPIRES_IN_KEY)
    if expires_in is not None:
        try:
            return now_ms + (int(expires_in) * 1000) - (TOKEN_EXPIRY_BUFFER_SECONDS * 1000)
        except (TypeError, ValueError):
            pass
    return now_ms + (DEFAULT_EXPIRY_SECONDS * 1000)


def generate_encryption_key(client_id: str, api_root: str) -> str:
    """Generate an encryption key for token storage from existing settings.

    Args:
        client_id (str): OAuth client ID.
        api_root (str): VectraRUX API root.

    Returns:
        str: SHA-256 hash hex string used for token encryption.

    """
    unique_string = f"{client_id}:{api_root}"
    return hashlib.sha256(unique_string.encode()).hexdigest()


class HandleExceptions:
    """A class to handle exceptions based on different actions."""

    def __init__(
        self,
        api_name: str,
        error: Exception,
        response: Any,
        error_msg: str = "An error occurred",
    ) -> None:
        """Initializes the HandleExceptions class.

        Args:
            api_name (str): API name.
            error (Exception): The error that occurred.
            error_msg (str, optional): A default error message. Defaults to "An error occurred".

        """
        self.api_name = api_name
        self.error = error
        self.response = response
        self.error_msg = error_msg

    def do_process(self) -> None:
        """Processes the error by calling the appropriate handler."""
        if self.response.status_code >= 500:
            raise InternalSeverError(
                f"It seems like the Vectra server is experiencing some issues, Status: {self.response.status_code}",
            )

        try:
            handler = self.get_handler()
            _exception, _error_msg = handler()
        except:
            _exception, _error_msg = self.common_exception()

        raise _exception(_error_msg)

    def get_handler(self) -> Callable[[], tuple[type[Exception], str]]:
        """Retrieves the appropriate handler function based on the api_name.

        Returns:
            function: The handler function corresponding to the api_name.

        """
        return {
            TAGGING_API_NAME: self.get_tags,
            DESCRIBE_DETECTION_API_NAME: self.list_with_validation_errors,
            DESCRIBE_ENTITY_API_NAME: self.list_with_validation_errors,
            LIST_ENTITIES_API_NAME: self.list_with_validation_errors,
            LIST_ENTITY_API_NAME: self.get_entity,
            LIST_DETECTIONS_API_NAME: self.list_with_validation_errors,
            LIST_ENTITY_DETECTIONS_API_NAME: self.list_with_validation_errors,
            ASSIGNMENT_API_NAME: self.get_assignment,
            UPDATE_ASSIGNMENT_API_NAME: self.get_assignment,
            LIST_ASSIGNMENTS_API_NAME: self.list_with_validation_errors,
            LIST_GROUPS_API_NAME: self._handle_uri_error_request,
            ADD_NOTE_API_NAME: self.handler_note_action,
            REMOVE_NOTE_API_NAME: self.handler_note_action,
            ASSIGN_ENTITY_API_NAME: self.get_assignment,
            DOWNLOAD_PCAP_API_NAME: self.get_file,
            UPDATE_GROUP_MEMBERS_API_NAME: self.update_group_members,
            LIST_USERS_API_NAME: self.get_user_list,
            LIST_ENTITY_NOTES_API_NAME: self.handler_note_action,
            UPDATE_ENTITY_NOTE_API_NAME: self.handler_note_action,
            LIST_TAGS_API_NAME: self.get_tags,
            SET_ENTITY_UNRESOLVED_PRIORITY_API_NAME: self.get_entity,
            SET_DETECTION_STATUS_API_NAME: self.get_entity,
            CLOSE_DETECTIONS_API_NAME: self.get_entity,
            OPEN_DETECTIONS_API_NAME: self.get_entity,
            SET_DETECTION_TICKET_API_NAME: self.get_entity,
            SET_ENTITY_TICKET_API_NAME: self.get_entity,
            QUERY_INVESTIGATION_API_NAME: self.get_query_investigation_error,
            GET_INVESTIGATION_RESULTS_API_NAME: self.get_investigation_error,
        }.get(self.api_name, self.common_exception)

    def common_exception(self) -> tuple[type[Exception], str]:
        """Handles common exceptions that don't have a specific handler.

        If the response status code is 400, it calls the appropriate handler for bad request errors.
        Otherwise, it calls the general error handler.
        """
        if self.response.status_code == 400:
            return self._handle_bad_request_error()
        if self.response.status_code == 401:
            return UnauthorizeException, "UnauthorizeException"

        return self._handle_general_error()

    def _handle_general_error(self) -> tuple[type[Exception], str]:
        """Handles general errors by formatting the error message and returning the appropriate
        exception.

        Returns:
            tuple: A tuple containing the exception class and the formatted error message.

        """
        error_msg = f"{self.error_msg}: {self.error} - {self.error.response.content}"

        return VectraRUXException, error_msg

    def _handle_bad_request_error(self) -> tuple[type[Exception], str]:
        error_response = self.response.json()

        if isinstance(error_response, list) and len(error_response) > 0:
            # If the response is a list, return the first error message
            return BadRequestException, error_response[0]
        if isinstance(error_response, dict):
            if "_meta" in error_response:
                # Remove the _meta key from the error response
                del error_response["_meta"]

            # Extract the error message from the response
            error_msg = error_response.get(list(error_response.keys())[0])
            return BadRequestException, error_msg

        # If no error message is found, return the general error message
        return self._handle_general_error()

    def _handle_not_found_error(self) -> tuple[type[Exception], str]:
        """The default handler for 404 error.

        Raises:
            ItemNotFoundException: An exception with a formatted error message.

        """
        status_code = self.response.status_code
        res = self.response.json()
        if status_code == 404:
            error_msg = res.get("detail")
            return ItemNotFoundException, f"{error_msg}"
        return self.common_exception()

    def get_tags(self) -> tuple[type[Exception], str]:
        """Handler for adding tags.

        Raises:
            AddTagException: An exception with a specific error message.

        """
        # Logic to extract error
        status_code = self.response.status_code
        res = self.response.json()
        if status_code == 404:
            error_msg = res.get("message") or res.get("reason")
            status = res.get("status")
            return ItemNotFoundException, f"{status}: {error_msg}"
        return self.common_exception()

    def get_assignment(self) -> tuple[type[Exception], str]:
        """The default handler for assignment.

        Raises:
            UserNotPermittedException: An exception with a formatted error message.
            ItemNotFoundException: An exception with a specific error message.

        """
        status_code = self.response.status_code
        res = self.response.json()
        if status_code == 400:
            error_msg = ""
            for error in res["errors"]:
                error_msg += error.get("title")
            return UserNotPermittedException, error_msg
        if status_code == 409:
            errors = res.get("errors") if isinstance(res, dict) else None
            error_msg = None
            if isinstance(errors, list):
                error_msg = " ".join(
                    str(e.get("message")) for e in errors if isinstance(e, dict) and e.get("message")
                )
            error_msg = error_msg or res.get("detail") or "Conflict while processing the assignment."
            return ItemNotFoundException, f"{error_msg}"
        if status_code == 404:
            error_msg = res.get("detail")
            return ItemNotFoundException, f"{error_msg}"
        return self.common_exception()

    def list_with_validation_errors(self) -> tuple[type[Exception], str]:
        """Handler for list actions (assignments, detections).

        For a 400 (e.g. an invalid timestamp parameter) the "message" field of the errors
        returned by the API is used as the error message.
        """
        if self.response.status_code == 400:
            try:
                errors = self.response.json().get("errors")
            except (ValueError, AttributeError):
                return self.common_exception()
            if isinstance(errors, list):
                messages = [
                    str(e["message"])
                    for e in errors
                    if isinstance(e, dict) and e.get("message")
                ]
                if messages:
                    return BadRequestException, " ".join(messages)
        if self.api_name != LIST_ASSIGNMENTS_API_NAME:
            return self.get_entity()
        return self.common_exception()

    def _handle_uri_error_request(self) -> tuple[type[Exception], str]:
        """Handles the request URI too long error.

        If the response status code is 414, it returns a LongURIException with a specific error
        message.
        Otherwise, it calls the common exception handler.

        Returns:
            tuple: A tuple containing the exception class and the formatted error message.

        """
        status_code = self.response.status_code

        if status_code == 414:
            error_msg = (
                "The combined length of all parameter values exceeds the allowed limit."
            )
            return LongURIException, error_msg
        if status_code == 400:
            return self.list_with_validation_errors()

        return self.common_exception()

    def handler_note_action(self) -> tuple[type[Exception], str]:
        """Handler for note related action.

        Raises:
            ItemNotFoundException: An exception with a specific error message.

        """
        if not self.response.content:
            error_msg = "Entity ID is invalid"
            return ItemNotFoundException, error_msg

        status_code = self.response.status_code

        res = (
            self.response.json()
            if "application/json" in self.response.headers.get("Content-Type")
            else {}
        )

        error_messages = {
            403: (
                UserNotPermittedException,
                res.get("detail", "User not permitted to perform this action"),
            ),
            404: (ItemNotFoundException, "Entity ID or Note ID does not exist"),
            413: (
                RequestEntityTooLargeException,
                "Note is too large for the requested URL",
            ),
        }

        if status_code in error_messages:
            exception, error_msg = error_messages[status_code]
            return exception, error_msg

        return self.common_exception()

    def update_group_members(self) -> tuple[type[Exception], str]:
        """Handles the assign group request error.
        If the response status code is 422, it extracts the error message from the response and
        returns a BadRequestException with the error message.
        Otherwise, it calls the common exception handler.

        Returns:
            tuple: A tuple containing the exception class and the formatted error message.

        """
        status_code = self.response.status_code
        error_response = self.response.json()
        if status_code == 422:
            error_msg = error_response["_meta"]["message"]
            error = error_msg.get("members") if isinstance(error_msg, dict) else []
            members = []
            # Extract the error message
            if isinstance(error, list):
                pattern1 = r"members value '([^']*)' is invalid\."
                pattern2 = r"IP address is not valid: (.*)"
                group_type = (
                    "domain" if error and error[0].startswith("members") else "IP"
                )
                for err in error:
                    match1 = re.search(pattern1, err)
                    match2 = re.search(pattern2, err)
                    members.append(match1.group(1) if match1 else match2.group(1))

                if not members:
                    error_msg = "Error: This group cannot be edited. "
                else:
                    error_msg = f"Following {group_type}s are invalid: {', '.join(members)}, Please provide a valid {group_type}s."
            else:
                error_msg = error + ", Provide a valid member that exists."
            return BadRequestException, error_msg

        if status_code == 404:
            error_msg = "Group id does not exist, please provide a valid group id."
            return ItemNotFoundException, error_msg

        return self.common_exception()

    def get_file(self) -> tuple[type[Exception], str]:
        """Handler for downloading file.

        Raises:
            ItemNotFoundException: An exception with a specific error message.

        """
        # Logic to extract error
        status_code = self.response.status_code
        if status_code == 404:
            error_msg = "File Not Found"
            return ItemNotFoundException, f"{status_code}: {error_msg}"
        return self.common_exception()

    def get_entity(self) -> tuple[type[Exception], str]:
        """The default handler for getting entity.

        Raises:
            ItemNotFoundException: An exception with a formatted error message.

        """
        status_code = self.response.status_code
        res = self.response.json()
        if status_code == 404:
            error_msg = res.get("detail", "Entity not found for the given entity ID.")
            return ItemNotFoundException, f"{error_msg}"
        return self.common_exception()

    def get_user_list(self) -> tuple[type[Exception], str]:
        """Handles exceptions for getting user list.

        Raises:
            BadRequestException: An exception with a specific error message.

        """
        status_code = self.response.status_code
        response = self.response.json()
        if status_code == 400 and isinstance(response, list):
            error_msg = "Invalid role provided. Please provide an existing role."
            return BadRequestException, error_msg
        if status_code == 400 and isinstance(response, dict):
            return self.list_with_validation_errors()

        return self.common_exception()

    def get_investigation_error(self) -> tuple[type[Exception], str]:
        """Handles exceptions for getting investigation results.

        Raises:
            BadRequestException: An exception with a specific error message.

        """
        status_code = self.response.status_code
        if status_code == 404:
            error_msg = "Invalid request id provided. Please provide an existing investigation request id."
            return BadRequestException, error_msg

        return self.common_exception()

    def get_query_investigation_error(self) -> tuple[type[Exception], str]:
        """Handler for the query investigation action.

        Handles the 400 response returned when the query syntax is invalid or an
        unsupported query version is provided, e.g.:
            {
                "error": {
                    "extra": [{"message": "query parsing failed: ...", ...}],
                    "errorCode": "SYNTAX_ERROR",
                    "errorId": "Q3H0A4"
                }
            }

        Raises:
            BadRequestException: An exception with a formatted error message.

        """
        status_code = self.response.status_code
        if status_code == 400:
            error_msg = "Invalid query provided. Please provide a valid query that follows the required syntax."
            return BadRequestException, error_msg

        return self.common_exception()


def validate_integer(
    value: int | str,
    zero_allowed: bool = False,
    allow_negative: bool = False,
    field_name: str | None = None,
) -> int:
    """Validates if the given value is an integer.

    Args:
        value (int|str): The value to be validated.
        zero_allowed (bool, optional): If True, zero is a valid integer. Defaults to False.
        allow_negative (bool, optional): If True, negative integers are allowed. Defaults to False.
        field_name (str, optional): The name of the field being validated. Defaults to None.

    Raises:
        InvalidIntegerException: If the given value is not a valid integer.

    Returns:
        int: The validated integer value.

    """
    try:
        value = int(value)
        if not zero_allowed and value == 0:
            raise InvalidIntegerException(
                f"Please enter a valid integer value for '{field_name}'.",
            )
        if not allow_negative and value < 0:
            raise InvalidIntegerException(
                f"Please enter a valid non-negative integer value for '{field_name}'.",
            )
        return value
    except:
        raise InvalidIntegerException(
            f"Please enter a valid integer value for '{field_name}'.",
        )


def extract_fields(
    response: dict[str, Any],
    mandatory_fields: list[str],
) -> dict[str, Any]:
    """Extracts the mandatory fields and any additional fields that are present in the response
    up to the total number of required fields. If the total number of fields in the response
    is less than or equal to the total number of required fields, the entire response is returned.

    Args:
        response (dict): The response to extract the fields from.
        mandatory_fields (list): A list of the mandatory fields to extract.

    Returns:
        dict: A dictionary with the extracted fields.

    """
    updated_response = {
        key: response[key]
        for key, value in response.items()
        if not isinstance(value, (list, dict))
    }
    present_fields = {key: response[key] for key in mandatory_fields if key in response}

    total_fields_in_response = len(response)

    result = {}
    result.update(present_fields)

    total_required = len(mandatory_fields)

    remaining_fields_count = len(mandatory_fields) - len(present_fields)

    if total_fields_in_response <= total_required:
        return updated_response
    if remaining_fields_count > 0:
        remaining_fields = [key for key in response if key not in result]
        result.update(
            {key: response[key] for key in remaining_fields[:remaining_fields_count]},
        )

    return result


def process_action_parameter(action_parameter: str | None) -> list[str] | None:
    """Processes the given action parameter by splitting it by comma, stripping each
    of the resulting strings and returning them as a list of strings.

    Args:
        action_parameter (str): The parameter to be processed

    Returns:
        list: A list of strings

    """
    return (
        list(
            set(
                parameter.strip()
                for parameter in action_parameter.split(",")
                if parameter.strip()
            ),
        )
        if action_parameter
        else None
    )


def validator(
    value: int | str | None,
    zero_allowed: bool = False,
    name: str | None = None,
) -> int | None:
    if value:
        return validate_integer(value, zero_allowed=zero_allowed, field_name=name)
    return None


def save_attachment(path: str, name: str, content: bytes) -> str:
    """Save attachment

    Args:
        path (str): File Path
        name (str): File Name
        content (str): File content

    Returns:
        file path: File path where file will add

    """
    # Create path if not exists
    if not os.path.exists(path):
        os.makedirs(path)
    # File local path
    local_path = os.path.join(path, name)

    with open(local_path, "wb") as file:
        file.write(content)
    return local_path


def validate_limit_param(limit: str | None, param_name: str = "Limit") -> str | int:
    limit = limit.strip() if limit is not None else limit
    if limit == "0":
        raise InvalidIntegerException(f"{param_name} must be greater than 0.")

    return limit or 0


def get_alert_id(
    entity_id: str | int,
    last_modified_timestamp: str | int,
    entity_type: str,
) -> str:
    return f"{entity_type}#{entity_id}-{last_modified_timestamp}"


def get_detection_alert_id(detection_id: str, event_id: str) -> str:
    return f"{DETECTION_ALERT_ID_PREFIX}{detection_id}-{event_id}"


# Job functions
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
    except:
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


def get_case_entities(siemplify: Any, case_id: str | int) -> dict[str, Any]:
    """Fetch all entities associated with a given case.

    Args:
        case_id (str): The unique ID of the case.

    Returns:
        list of dict: List of entities in the case (entity_id, entity_name, etc.).

    """
    return siemplify._get_case_by_id(case_id)


def get_case_detections(
    siemplify: Any,
    entities: dict[str, Any],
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
                f"Case - {o_case}, Alert - {alert.get('identifier')} does not fall under the Product names - {product_names}.",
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
                    comment = f"Closing Alert - '{alert_name}' from case - {case_id} as it is duplicate events found: {identical_alerts}"
                    closed_alerts_count += remove_alert_from_case(
                        case_id,
                        alert_name,
                        comment,
                    )
            else:
                siemplify.LOGGER.info(
                    f"Alert '{alert_name}' in case {case_id} can not be removed as it contains more events then other alerts in same or other identical case",
                )

    siemplify.LOGGER.info(f"Total {closed_cases_count} cases closed")
    siemplify.LOGGER.info(f"Total {closed_alerts_count} alerts closed")


def process_action_parameter_integer(action_parameter: str | None, field_name: str) -> list[str]:
    """Processes the given action parameter by splitting it by comma, stripping each
    of the resulting strings and returning them as a list of string.

    Args:
        action_parameter (str): The parameter to be processed
        field_name (str): The name of the parameter

    Returns:
        list: A list of strings

    """
    if action_parameter:
        return [
            str(validate_integer(parameter.strip(), field_name=field_name))
            for parameter in action_parameter.split(",")
            if parameter.strip()
        ]
    return []


def _map_value_to_spec(value: Any, spec: Any) -> Any:
    """Recursively convert a positional value into dict form using its type spec.

    Spec shapes (from ``meta.columns``):
        - scalar: ``{"type": "string"}``            -> value returned as is
        - array:  ``[<item spec>]``                 -> each item converted
        - struct: ``{"field": <spec>, ...}``        -> positional list or keyed dict
                                                       converted to a keyed dict
    Values that do not match the spec shape are returned unchanged.
    """
    if isinstance(spec, list) and spec:
        if isinstance(value, (list, tuple)):
            return [_map_value_to_spec(item, spec[0]) for item in value]
        return value

    if isinstance(spec, dict) and "type" not in spec:
        if isinstance(value, (list, tuple)):
            return {
                field: _map_value_to_spec(item, sub_spec)
                for (field, sub_spec), item in zip(spec.items(), value)
            }
        if isinstance(value, dict):
            return {
                field: _map_value_to_spec(value.get(field), sub_spec)
                for field, sub_spec in spec.items()
            }

    return value


def rows_to_dicts(response: dict[str, Any], result_key: str) -> list[Any]:
    """Return the rows under ``result_key`` as dicts.

    Some APIs return each row as a positional list of values, with the column
    names and types described in ``response["meta"]["columns"]``
    (``[[name, [type_spec]], ...]``). Such rows (and any nested structs/arrays)
    are mapped to dicts. Rows that already are dicts, or responses without
    ``meta.columns``, are returned unchanged.

    Args:
        response (dict): The API response.
        result_key (str): The key holding the rows.

    Returns:
        list: The rows as dicts where a column mapping is available.

    """
    rows = response.get(result_key) or []
    meta = response.get("meta")
    columns = meta.get("columns") if isinstance(meta, dict) else None
    if not columns or not isinstance(rows, list):
        return rows

    parsed_columns = [
        (column[0], column[1][0] if len(column) > 1 and column[1] else None)
        for column in columns
    ]
    return [
        {
            name: _map_value_to_spec(value, spec)
            for (name, spec), value in zip(parsed_columns, row)
        }
        if isinstance(row, (list, tuple))
        else row
        for row in rows
    ]
