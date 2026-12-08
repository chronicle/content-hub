# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Backend-neutral transport models shared by `mp.dev_env` clients and `mp.execute`.

Both `ChronicleClient` and the legacy `BackendAPI` normalize their responses into
these records, so callers never depend on which backend served the request.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import time
from http import HTTPStatus
from pathlib import Path  # ruff:ignore[typing-only-standard-library-import]
from typing import TYPE_CHECKING, Any

import requests

from mp.dev_env.errors import (
    API_TIMEOUT_CODE,
    NETWORK_ERROR_CODE,
    ApiRequestError,
    CaseNotFoundError,
    StagingNotFoundError,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

logger: logging.Logger = logging.getLogger(__name__)

DEFAULT_SCRIPT_RESULT_NAME: str = "is_success"
DEFAULT_ACTION_TIMEOUT_SECONDS: int = 180

HttpTimeout = tuple[int, int]
"""A `(connect, read)` timeout pair in seconds, as accepted by `requests`."""


@dataclasses.dataclass(frozen=True, slots=True)
class DeployedIntegration:
    """The outcome of building, zipping, and uploading a local integration."""

    identifier: str
    is_staging: bool
    built_dir: Path


@dataclasses.dataclass(frozen=True, slots=True)
class InstalledIntegrationInfo:
    """An integration installed on the platform (Production or Staging copy)."""

    identifier: str
    display_name: str
    is_staging: bool = False
    production_identifier: str | None = None


@dataclasses.dataclass(frozen=True, slots=True)
class IntegrationInstanceInfo:
    """A configured or unconfigured instance of an installed integration."""

    identifier: str
    display_name: str
    configured: bool
    environment: str


@dataclasses.dataclass(frozen=True, slots=True)
class CaseAlertInfo:
    """An alert attached to a case, normalized to upper-case enum names."""

    alert_group_identifier: str
    status: str
    display_name: str = ""
    identifier: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class CaseSummary:
    """A case as listed by the platform, normalized to upper-case enum names."""

    case_id: int
    title: str
    case_type: str
    status: str
    environment: str
    priority: str = ""
    create_time: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class CaseDetails(CaseSummary):
    """A single case together with its alerts."""

    alerts: tuple[CaseAlertInfo, ...] = ()


@dataclasses.dataclass(frozen=True, slots=True)
class DeployedActionSummary:
    """A deployed action as listed by the platform, used for name resolution."""

    identifier: str
    display_name: str


@dataclasses.dataclass(frozen=True, slots=True)
class RemoteActionParamDef:
    """An action parameter definition, with `param_type` as an mp `ActionParamType` name."""

    name: str
    param_type: str
    mandatory: bool
    default_value: str | None = None
    optional_values: tuple[str, ...] = ()
    description: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class ActionPayload:
    """The script and parameters of the action to execute.

    `parameter_values` holds the final string-encoded value of every parameter,
    after merging action defaults, run-config values, and CLI overrides.
    """

    display_name: str
    script: str
    parameters: tuple[RemoteActionParamDef, ...] = ()
    parameter_values: dict[str, str] = dataclasses.field(default_factory=dict)
    script_result_name: str = DEFAULT_SCRIPT_RESULT_NAME
    timeout_seconds: int = DEFAULT_ACTION_TIMEOUT_SECONDS
    is_async: bool = False


@dataclasses.dataclass(frozen=True, slots=True)
class IdeActionTestRequest:
    """A request to run an action through the IDE test runner against a test case."""

    prod_id: str
    is_staging: bool
    instance_id: str
    case_id: int
    action: ActionPayload


@dataclasses.dataclass(frozen=True, slots=True)
class LiveCaseActionRequest:
    """A request to run an action as a manual action on a live case alert."""

    prod_id: str
    instance_id: str
    case_id: int
    alert_group_identifier: str
    action: ActionPayload
    timeout_seconds: int = DEFAULT_ACTION_TIMEOUT_SECONDS
    poll_interval_seconds: float = 2.0


@dataclasses.dataclass(frozen=True, slots=True)
class PingExecutionResult:
    """The outcome of an integration instance connectivity test."""

    successful: bool
    message: str


@dataclasses.dataclass(frozen=True, slots=True)
class ActionExecutionResult:
    """The normalized outcome of an action execution on either backend.

    `status` is `"success"` when the platform ran the script without a runner
    failure, and `"error"` otherwise. `result_value` is the action's own domain
    return value and never affects `status`.
    """

    status: str
    output: str = ""
    debug_output: str = ""
    result_name: str | None = None
    result_value: str | None = None
    result_json: Any = None
    result_json_raw: str | None = None
    engine_status: str | None = None
    error_message: str | None = None
    error_code: str | None = None
    """The JSON error code to report for an `error` result, or None for `ACTION_FAILED`."""


IDE_FAILURE_SENTINELS: tuple[str, ...] = (
    "Traceback (most recent call last):",
    "Script did not return expected data",
    "PythonProcess Has timed out",
    "Unknown error running",
)

ACTION_STATUS_NAMES: tuple[str, ...] = (
    "FAULTED",
    "ASYNC_PENDING",
    "COMPLETED",
    "PENDING_USER_INPUT",
    "PENDING_PREVIOUS_STEPS",
    "STARTED",
    "FAULTED_AND_SKIPPED",
    "HANDLED_TIMEDOUT",
    "UNHANDLED_TIMEDOUT",
    "TERMINATED",
    "NOT_RUN_AND_SKIPPED",
    "PENDING_ACTION_TIMEOUT",
    "PENDING_ACTION_TIMEOUT_AND_SKIPPED",
    "PENDING_RETRY",
)
# `HANDLED_TIMEDOUT` is treated as an error in `mp execute` so timed-out scripts surface with exit 1.
ACTION_STATUS_COMPLETED: str = "COMPLETED"
ACTION_STATUS_PENDING: frozenset[str] = frozenset({
    "ASYNC_PENDING",
    "PENDING_PREVIOUS_STEPS",
    "PENDING_RETRY",
    "STARTED",
})


def has_ide_execution_failure_sentinel(output: str | None, debug_output: str | None) -> bool:
    """Check whether the IDE runner reported a script crash despite an HTTP 200 response.

    Args:
        output: The `output` text returned by the runner.
        debug_output: The `debugOutput` text returned by the runner.

    Returns:
        True if any known runner failure sentinel appears in either text.

    """
    combined: str = f"{output or ''}\n{debug_output or ''}"
    return any(sentinel in combined for sentinel in IDE_FAILURE_SENTINELS)


def _reject_non_finite_json(token: str) -> object:
    msg: str = f"Non-finite JSON constant {token!r} is not valid JSON."
    raise ValueError(msg)


def parse_result_json(raw: object) -> tuple[Any, str | None]:
    """Parse a `resultJson`-style value defensively.

    Args:
        raw: The raw value from the API: usually a JSON string, sometimes an
            already-decoded object, or empty.

    Returns:
        `(parsed, None)` when the value is valid JSON (or already decoded), and
        `(None, raw)` when it is a string that is not valid JSON.

    """
    if raw is None:
        return None, None
    if not isinstance(raw, str):
        return raw, None
    if not raw.strip():
        return None, None
    try:
        return json.loads(raw, parse_constant=_reject_non_finite_json), None
    except (json.JSONDecodeError, ValueError):
        return None, raw


def normalize_action_status(value: object) -> str:
    """Normalize a manual-action execution status value to its upper-case name.

    Args:
        value: A status name (GCP) or integer code (Legacy SOAR).

    Returns:
        The enum name, or `UNKNOWN(<value>)` for unrecognized values.

    """
    if isinstance(value, bool):
        return f"UNKNOWN({value})"
    if isinstance(value, int):
        if 0 <= value < len(ACTION_STATUS_NAMES):
            return ACTION_STATUS_NAMES[value]
        return f"UNKNOWN({value})"
    if isinstance(value, str):
        text: str = value.strip()
        if text.isdigit():
            return normalize_action_status(int(text))
        name: str = text.upper()
        if name in ACTION_STATUS_NAMES:
            return name
    return f"UNKNOWN({value})"


@dataclasses.dataclass(frozen=True, slots=True)
class LiveActionSnapshot:
    """One observation of a manual action result while polling."""

    status: str
    result_id: str = ""
    output: str = ""
    result_name: str | None = None
    result_value: str | None = None
    result_json: object = None


MAX_CONSECUTIVE_POLL_ERRORS: int = 4
MAX_POLL_RETRY_BACKOFF_SECONDS: float = 15.0
POLL_HEARTBEAT_INTERVAL_SECONDS: float = 30.0
MIN_POLL_READ_TIMEOUT_SECONDS: int = 10
POLL_READ_TIMEOUT_MARGIN_SECONDS: int = 15
TRANSIENT_POLL_STATUS_CODES: frozenset[int] = frozenset({
    HTTPStatus.TOO_MANY_REQUESTS,
    HTTPStatus.BAD_GATEWAY,
    HTTPStatus.SERVICE_UNAVAILABLE,
    HTTPStatus.GATEWAY_TIMEOUT,
})
TRANSIENT_POLL_ERROR_CODES: frozenset[str] = frozenset({API_TIMEOUT_CODE, NETWORK_ERROR_CODE})


def wait_for_live_action(
    initial: LiveActionSnapshot,
    fetch: Callable[[str, HttpTimeout], LiveActionSnapshot],
    *,
    timeout_seconds: int,
    poll_interval_seconds: float,
) -> tuple[LiveActionSnapshot, bool]:
    """Poll a manual action result while it is pending, riding out transient poll failures.

    Every sleep and every poll's read timeout is clamped to the remaining time, so
    polling never overruns `timeout_seconds` by more than one short final poll.
    Up to `MAX_CONSECUTIVE_POLL_ERRORS` transient failures in a row (HTTP 429,
    502, 503, 504, timeouts, and connection errors) are retried with a bounded
    backoff; a successful poll resets the count. A heartbeat is logged about
    every `POLL_HEARTBEAT_INTERVAL_SECONDS` while the action is pending.

    Args:
        initial: The snapshot returned when the action was dispatched.
        fetch: Fetches a fresh snapshot for a result id with a `(connect, read)` HTTP timeout.
        timeout_seconds: The total time to keep polling.
        poll_interval_seconds: The delay between polls.

    Returns:
        The last snapshot, and whether polling stopped because of the timeout.

    Raises:
        ApiRequestError: For a non-transient poll failure, or once transient
            failures exceed `MAX_CONSECUTIVE_POLL_ERRORS` in a row.
        requests.RequestException: For an untranslated non-transient failure.

    """
    snapshot: LiveActionSnapshot = initial
    started: float = time.monotonic()
    deadline: float = started + timeout_seconds
    next_heartbeat: float = started + POLL_HEARTBEAT_INTERVAL_SECONDS
    consecutive_errors: int = 0
    while snapshot.status in ACTION_STATUS_PENDING:
        result_id: str = snapshot.result_id or initial.result_id
        if not result_id:
            msg: str = f"Platform returned pending status {snapshot.status!r} without a result ID to poll."
            raise ApiRequestError(msg)
        remaining: float = deadline - time.monotonic()
        if remaining <= 0:
            return snapshot, True

        delay: float = poll_interval_seconds
        if consecutive_errors:
            delay = min(poll_interval_seconds * 2 ** (consecutive_errors - 1), MAX_POLL_RETRY_BACKOFF_SECONDS)
        time.sleep(max(0.0, min(delay, remaining)))
        try:
            snapshot = fetch(result_id, poll_http_timeout(deadline - time.monotonic()))
        except (ApiRequestError, requests.RequestException) as e:
            consecutive_errors += 1
            if not is_transient_poll_error(e) or consecutive_errors > MAX_CONSECUTIVE_POLL_ERRORS:
                raise
            logger.warning(
                "Polling the action result failed (%d/%d, retrying): %s",
                consecutive_errors,
                MAX_CONSECUTIVE_POLL_ERRORS,
                e,
                extra={"markup": False},
            )
            continue

        consecutive_errors = 0
        now: float = time.monotonic()
        if snapshot.status in ACTION_STATUS_PENDING and now >= next_heartbeat:
            logger.info(
                "Action still %s (%ds elapsed, timeout=%ds)...",
                snapshot.status,
                int(now - started),
                timeout_seconds,
                extra={"markup": False},
            )
            next_heartbeat = now + POLL_HEARTBEAT_INTERVAL_SECONDS
    return snapshot, False


def is_transient_poll_error(error: Exception) -> bool:
    """Check whether a failed result poll is worth retrying.

    Args:
        error: The exception raised by the poll.

    Returns:
        True for HTTP 429, 502, 503, 504, timeouts, and connection errors.

    """
    if isinstance(error, ApiRequestError):
        return error.status_code in TRANSIENT_POLL_STATUS_CODES or error.code in TRANSIENT_POLL_ERROR_CODES
    return isinstance(error, (requests.ConnectionError, requests.Timeout))


def poll_http_timeout(remaining_seconds: float) -> HttpTimeout:
    """Return the `(connect, read)` timeout of one result poll, clamped to the remaining time.

    Args:
        remaining_seconds: The time left until the polling deadline.

    Returns:
        A read timeout of at most `POLL_TIMEOUT`, and at least `MIN_POLL_READ_TIMEOUT_SECONDS`.

    """
    read: int = max(MIN_POLL_READ_TIMEOUT_SECONDS, int(remaining_seconds) + POLL_READ_TIMEOUT_MARGIN_SECONDS)
    return CONNECT_TIMEOUT, min(POLL_TIMEOUT, read)


RESOURCE_LINK_MARKER: str = "<% resources/GetActionResultsById/"
RESOURCE_LINK_NOTE: str = (
    "Note: the platform stored this action's result (over 25,000 characters) as a separate resource and "
    "returned a '<% resources/GetActionResultsById/... %>' link instead of the full content. Open the case "
    "in the SecOps UI to read the full result."
)


def live_action_result(
    snapshot: LiveActionSnapshot,
    *,
    timed_out: bool,
    timeout_seconds: int,
    result_name: str | None = None,
) -> ActionExecutionResult:
    """Convert the final manual action snapshot to an execution result.

    Args:
        snapshot: The last observed snapshot.
        timed_out: Whether polling stopped because of the timeout.
        timeout_seconds: The polling timeout, used in the error message.
        result_name: The script result name to report when the platform returns none.

    Returns:
        A `success` result for `COMPLETED`, otherwise an `error` result. When the
        platform replaced a large result with a resource link, the output ends
        with `RESOURCE_LINK_NOTE`.

    """
    parsed, raw = parse_result_json(snapshot.result_json)
    error: str | None = None
    error_code: str | None = None
    if timed_out:
        error = (
            f"Action still {snapshot.status} after {timeout_seconds}s polling timeout; it may still finish on the "
            "platform (check the case wall in the SecOps UI before re-running, or pass a larger --timeout next time)."
        )
        error_code = API_TIMEOUT_CODE
    elif snapshot.status != ACTION_STATUS_COMPLETED:
        error = f"Action finished with status {snapshot.status}."

    output: str = snapshot.output
    if has_resource_link(snapshot.output, snapshot.result_json):
        logger.warning(RESOURCE_LINK_NOTE, extra={"markup": False})
        output = f"{output}\n\n{RESOURCE_LINK_NOTE}" if output else RESOURCE_LINK_NOTE

    return ActionExecutionResult(
        status="success" if error is None else "error",
        output=output,
        result_name=snapshot.result_name or result_name,
        result_value=snapshot.result_value,
        result_json=parsed,
        result_json_raw=raw,
        engine_status=snapshot.status,
        error_message=error,
        error_code=error_code,
    )


def has_resource_link(output: str, result_json: object) -> bool:
    """Check whether the platform replaced an oversized result with a resource link.

    Args:
        output: The action output message.
        result_json: The raw result JSON (a string or an already-decoded object,
            such as `{"JsonResult": {"RawJson": "<% resources/... %>"}}`).

    Returns:
        True if either value contains `RESOURCE_LINK_MARKER`.

    """
    if RESOURCE_LINK_MARKER in output:
        return True
    if result_json is None:
        return False
    text: str = result_json if isinstance(result_json, str) else json.dumps(result_json, default=str)
    return RESOURCE_LINK_MARKER in text


def ide_action_result(
    *,
    output: str | None,
    debug_output: str | None,
    result_json: object,
    result_name: str | None,
    result_value: str | None = None,
) -> ActionExecutionResult:
    """Build the execution result of an IDE test run, applying the failure sentinels.

    Args:
        output: The runner `output` text.
        debug_output: The runner debug output.
        result_json: The raw result JSON value.
        result_name: The script result name.
        result_value: The script result value, when the backend returns it.

    Returns:
        An `error` result when a runner failure sentinel is present, else `success`.

    """
    parsed, raw = parse_result_json(result_json)
    failed: bool = has_ide_execution_failure_sentinel(output, debug_output)
    return ActionExecutionResult(
        status="error" if failed else "success",
        output=output or "",
        debug_output=debug_output or "",
        result_name=result_name,
        result_value=result_value,
        result_json=parsed,
        result_json_raw=raw,
        error_message="The action script failed; see debug_output for the traceback." if failed else None,
    )


_PASCAL_TO_ENUM_SEPARATOR: str = "_"


def normalize_enum_name(value: object) -> str:
    """Normalize an enum value such as `Test`, `Opened`, or `OPENED` to upper snake case.

    Args:
        value: The raw enum value from either backend.

    Returns:
        The upper snake case name (`"InProgress"` becomes `"IN_PROGRESS"`), or
        an empty string for missing values.

    """
    if value is None:
        return ""
    text: str = str(value).strip()
    if not text:
        return ""
    if text.isupper() or _PASCAL_TO_ENUM_SEPARATOR in text:
        return text.upper()
    chars: list[str] = []
    for index, char in enumerate(text):
        if char.isupper() and index > 0 and text[index - 1].islower():
            chars.append(_PASCAL_TO_ENUM_SEPARATOR)
        chars.append(char.upper())
    return "".join(chars)


DEFAULT_SCOPE: str = "All entities"
MANUAL_ACTION_PROVIDER: str = "Scripts"
ASYNC_POLLING_INTERVAL_SECONDS: int = 30
MIN_ASYNC_TOTAL_TIMEOUT_SECONDS: int = 300
CONNECT_TIMEOUT: int = 30
LOOKUP_TIMEOUT: int = 60
EXECUTE_TIMEOUT: int = 300
POLL_TIMEOUT: int = 120
LEGACY_UPLOAD_TIMEOUT: int = 300
EXECUTION_HTTP_MARGIN_SECONDS: int = 60
PING_READ_TIMEOUT: int = EXECUTE_TIMEOUT
PING_HTTP_TIMEOUT: HttpTimeout = (CONNECT_TIMEOUT, PING_READ_TIMEOUT)
PING_RETRY_HINT: str = (
    "The connectivity test did not answer in time; check the instance settings and the platform status, then re-run."
)
LEGACY_LOOKUP_HTTP_TIMEOUT: HttpTimeout = (CONNECT_TIMEOUT, LOOKUP_TIMEOUT)
LEGACY_UPLOAD_HTTP_TIMEOUT: HttpTimeout = (CONNECT_TIMEOUT, LEGACY_UPLOAD_TIMEOUT)
CASES_ORDER_BY: str = "createTime desc"
CASE_TYPE_TEST: str = "TEST"
CASE_STATUS_OPENED: str = "OPENED"
ALERT_STATUS_OPEN: str = "OPEN"


def execution_http_timeout(timeout_seconds: int) -> HttpTimeout:
    """Return the `(connect, read)` timeout for a call that runs a script for up to `timeout_seconds`.

    An unreachable host fails after `CONNECT_TIMEOUT`, while a slow script gets
    the full response window.

    Args:
        timeout_seconds: The script execution timeout.

    Returns:
        `CONNECT_TIMEOUT`, and a read timeout of at least `EXECUTE_TIMEOUT` that
        is always longer than the script timeout.

    """
    return CONNECT_TIMEOUT, max(EXECUTE_TIMEOUT, timeout_seconds + EXECUTION_HTTP_MARGIN_SECONDS)


def cases_filter(*, include_real_cases: bool) -> str:
    """Return the list-cases filter for open cases.

    Args:
        include_real_cases: Whether to include non-`TEST` cases.

    Returns:
        The backend filter expression.

    """
    if include_real_cases:
        return f"status='{CASE_STATUS_OPENED}'"
    return f"type='{CASE_TYPE_TEST}' and status='{CASE_STATUS_OPENED}'"


def find_staging_identifier(prod_id: str, integrations: list[InstalledIntegrationInfo]) -> str:
    """Find the Staging copy identifier of an integration.

    Args:
        prod_id: The Production integration identifier.
        integrations: The installed integrations, including Staging copies.

    Returns:
        The `<Id>__<Guid>` identifier of the Staging copy.

    Raises:
        StagingNotFoundError: If no Staging copy of `prod_id` is installed.

    """
    target: str = prod_id.casefold()
    for item in integrations:
        if item.is_staging and (item.production_identifier or "").casefold() == target:
            return item.identifier

    msg: str = (
        f"Integration '{prod_id}' has no Staging copy. Push it to Staging first with "
        f"'mp push integration {prod_id} --staging', or run against Production with --production."
    )
    raise StagingNotFoundError(msg)


def resource_id(item: Mapping[str, Any]) -> str:
    """Return the last segment of a resource `name`, such as `104` for `.../cases/104`.

    Args:
        item: A JSON resource.

    Returns:
        The last `name` segment, or an empty string.

    """
    return str(item.get("name") or "").rsplit("/", 1)[-1]


def instance_from_json(item: Mapping[str, Any]) -> IntegrationInstanceInfo:
    """Map an integration instance JSON resource (same keys on both backends).

    Args:
        item: The JSON resource.

    Returns:
        The integration instance.

    """
    return IntegrationInstanceInfo(
        identifier=str(item.get("identifier") or resource_id(item)),
        display_name=str(item.get("displayName") or ""),
        configured=bool(item.get("configured")),
        environment=str(item.get("environment") or ""),
    )


def action_summary_from_json(item: Mapping[str, Any]) -> DeployedActionSummary:
    """Map an integration action JSON resource to a summary.

    Args:
        item: The JSON resource.

    Returns:
        The action id and display name.

    """
    return DeployedActionSummary(
        identifier=str(item.get("id") or resource_id(item)),
        display_name=str(item.get("displayName") or ""),
    )


def action_payload_from_json(item: Mapping[str, Any], *, param_type_parser: Callable[[object], str]) -> ActionPayload:
    """Map a full integration action JSON resource to an action payload.

    Args:
        item: The JSON resource.
        param_type_parser: Converts the backend parameter type to an mp type name.

    Returns:
        The action payload, with no parameter values set yet.

    """
    parameters: tuple[RemoteActionParamDef, ...] = tuple(
        RemoteActionParamDef(
            name=str(param.get("displayName") or ""),
            param_type=param_type_parser(param.get("type")),
            mandatory=bool(param.get("mandatory")),
            default_value=None if param.get("defaultValue") is None else str(param.get("defaultValue")),
            optional_values=tuple(str(value) for value in param.get("optionalValues") or ()),
            description=str(param.get("description") or ""),
        )
        for param in item.get("parameters") or ()
        if isinstance(param, dict)
    )
    timeout: int = _as_int(item.get("timeoutSeconds")) or DEFAULT_ACTION_TIMEOUT_SECONDS
    return ActionPayload(
        display_name=str(item.get("displayName") or ""),
        script=str(item.get("script") or ""),
        parameters=parameters,
        script_result_name=str(item.get("scriptResultName") or DEFAULT_SCRIPT_RESULT_NAME),
        timeout_seconds=timeout,
        is_async=bool(item.get("async")),
    )


def parse_case_id(item: Mapping[str, Any], *, fallback: int | None = None) -> int:
    """Return the numeric id of a case from `id` (Legacy) or the `name` suffix (Chronicle).

    Args:
        item: The case JSON resource.
        fallback: The id to use when neither field holds an integer.

    Returns:
        The case id.

    Raises:
        CaseNotFoundError: If no id can be determined.

    """
    for candidate in (item.get("id"), resource_id(item)):
        value: int | None = _as_int(candidate)
        if value is not None:
            return value
    if fallback is not None:
        return fallback
    msg: str = f"Could not determine the case id of {item.get('name')!r}."
    raise CaseNotFoundError(msg)


def case_summary_from_json(item: Mapping[str, Any]) -> CaseSummary:
    """Map a case JSON resource (Chronicle names or Legacy PascalCase enums).

    Args:
        item: The case JSON resource.

    Returns:
        The case summary with upper-case enum names.

    """
    return CaseSummary(**_case_fields(item, fallback_case_id=None))


def case_alert_from_json(item: Mapping[str, Any]) -> CaseAlertInfo:
    """Map a case alert JSON resource.

    Args:
        item: The case alert JSON resource.

    Returns:
        The alert with an upper-case status.

    """
    return CaseAlertInfo(
        alert_group_identifier=str(item.get("alertGroupIdentifier") or ""),
        status=normalize_enum_name(item.get("status")),
        display_name=str(item.get("displayName") or ""),
        identifier=str(item.get("identifier") or ""),
    )


def case_details_from_json(
    case: Mapping[str, Any],
    alerts: list[Any],
    *,
    fallback_case_id: int,
) -> CaseDetails:
    """Map a case JSON resource and its alerts.

    Args:
        case: The case JSON resource.
        alerts: The case alert JSON resources.
        fallback_case_id: The requested case id, used when the resource has none.

    Returns:
        The case details.

    """
    return CaseDetails(
        **_case_fields(case, fallback_case_id=fallback_case_id),
        alerts=tuple(case_alert_from_json(alert) for alert in alerts if isinstance(alert, dict)),
    )


def manual_action_body(request: LiveCaseActionRequest) -> dict[str, Any]:
    """Build the manual action request shared by both backends.

    Args:
        request: The live case action request.

    Returns:
        The JSON request body.

    """
    script_name: str = f"{request.prod_id}_{request.action.display_name}"
    return {
        "caseId": request.case_id,
        "alertGroupIdentifiers": [request.alert_group_identifier],
        "actionProvider": MANUAL_ACTION_PROVIDER,
        "actionName": script_name,
        "scope": DEFAULT_SCOPE,
        "isPredefinedScope": True,
        "targetEntities": [],
        "properties": {
            "IntegrationInstance": request.instance_id,
            "ScriptName": script_name,
            "ScriptParametersEntityFields": json.dumps(request.action.parameter_values),
        },
    }


def live_snapshot_from_json(item: Mapping[str, Any]) -> LiveActionSnapshot:
    """Map a manual action result (Chronicle status names or Legacy status ints).

    Args:
        item: The action result JSON object.

    Returns:
        The snapshot; a missing status counts as `FAULTED`.

    """
    raw_status: object = item.get("status")
    return LiveActionSnapshot(
        status=ACTION_STATUS_NAMES[0] if raw_status is None else normalize_action_status(raw_status),
        result_id=str(item.get("id") or ""),
        output=str(item.get("message") or ""),
        result_name=str(item.get("resultName") or "") or None,
        result_value=None if item.get("resultValue") is None else str(item.get("resultValue")),
        result_json=item.get("resultJsonObject"),
    )


def _case_fields(item: Mapping[str, Any], *, fallback_case_id: int | None) -> dict[str, Any]:
    return {
        "case_id": parse_case_id(item, fallback=fallback_case_id),
        "title": str(item.get("displayName") or item.get("title") or ""),
        "case_type": normalize_enum_name(item.get("type")),
        "status": normalize_enum_name(item.get("status")),
        "environment": str(item.get("environment") or ""),
        "priority": normalize_enum_name(item.get("priority")),
        "create_time": str(item.get("createTime") or ""),
    }


def _as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None
