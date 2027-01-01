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

from __future__ import annotations

from types import SimpleNamespace

import pytest
import requests
from integration_testing.common import create_entity
from integration_testing.logger import Logger
from integration_testing.requests.response import MockResponse
from TIPCommon.base.action import EntityTypesEnum
from TIPCommon.base.action.data_models import ExecutionState
from TIPCommon.exceptions import ActionSetupError, ParameterExtractionError

from microsoft_defender_atp.core.constants import MACHINE_ENTITY_TYPES, ErrorType
from microsoft_defender_atp.core.exceptions import DefenderException, DefenderNotFoundException
from microsoft_defender_atp.core.MicrosoftDefenderATPManager import (
    MicrosoftDefenderATPError,
    MicrosoftDefenderATPForbiddenError,
    MicrosoftDefenderATPManager,
    MicrosoftDefenderATPValidationError,
)
from microsoft_defender_atp.core.UtilsManager import (
    ActionResultSummaryInput,
    EndpointFailure,
    EndpointFailureTracker,
    ScopedSummaryLogger,
    build_action_result_summary,
    classify_exception,
    classify_live_response_failure,
    dominant_error_type,
    get_summary_scope_from_ids,
    log_action_result_summary,
)
from microsoft_defender_atp.tests.common import SUMMARY_LINE_PATTERN


def _wrapped(wrapper: type[Exception], inner: Exception) -> Exception:
    """Wrap an exception the same way TIPCommon wraps setup and parameter failures.

    Args:
        wrapper: TIPCommon wrapper exception class.
        inner: Exception raised inside the wrapped step.

    Returns:
        The wrapper exception with the inner exception as __cause__.
    """
    try:
        raise wrapper(inner) from inner
    except wrapper as error:
        return error


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (DefenderNotFoundException("Machine with ID x was not found."), ("ENDPOINT_NOT_FOUND", None)),
        (MicrosoftDefenderATPError("Failed", status_code=401), ("AUTHENTICATION_FAILED", 401)),
        (MicrosoftDefenderATPError("Failed", status_code=403), ("PERMISSION_DENIED", 403)),
        (MicrosoftDefenderATPError("Rate limited", status_code=429), ("RATE_LIMITED", 429)),
        (MicrosoftDefenderATPError("Failed", status_code=500), ("VENDOR_ERROR", 500)),
        (MicrosoftDefenderATPError("Failed", status_code=404), ("VENDOR_ERROR", 404)),
        (MicrosoftDefenderATPError("There is no task with id 1"), ("VENDOR_ERROR", None)),
        (
            MicrosoftDefenderATPError("Unable to generate access token for Microsoft Defender ATP. x", status_code=400),
            ("AUTHENTICATION_FAILED", 400),
        ),
        (
            MicrosoftDefenderATPError("Unable to generate access token for Microsoft Defender ATP. x", status_code=429),
            ("RATE_LIMITED", 429),
        ),
        (
            MicrosoftDefenderATPError("Unable to generate access token for Microsoft Defender ATP. x", status_code=503),
            ("VENDOR_ERROR", 503),
        ),
        (MicrosoftDefenderATPForbiddenError(), ("PERMISSION_DENIED", None)),
        (MicrosoftDefenderATPValidationError("Invalid isolation type"), ("INVALID_INPUT", None)),
        (DefenderException("Machine already has an active request."), ("VENDOR_ERROR", None)),
        (requests.ConnectionError("refused"), ("CONNECTION_ERROR", None)),
        (requests.Timeout("timed out"), ("CONNECTION_ERROR", None)),
        (RuntimeError("crash"), ("UNKNOWN_ERROR", None)),
    ],
)
def test_classify_exception(error: Exception, expected: tuple[str, int | None]) -> None:
    """Each exception class and HTTP status maps to one error type and keeps the HTTP status."""
    error_type, exc_type, http_status = classify_exception(error)

    assert (error_type, http_status) == expected
    assert exc_type == type(error).__name__


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (_wrapped(ActionSetupError, MicrosoftDefenderATPError("x", status_code=403)), "PERMISSION_DENIED"),
        (_wrapped(ActionSetupError, Exception("Missing configuration")), "CONFIGURATION_ERROR"),
        (_wrapped(ActionSetupError, DefenderNotFoundException("x")), "CONFIGURATION_ERROR"),
        (_wrapped(ParameterExtractionError, Exception("Missing mandatory parameter File Path")), "INVALID_INPUT"),
    ],
)
def test_classify_exception_unwraps_tipcommon_wrappers(error: Exception, expected: str) -> None:
    """TIPCommon wrappers are unwrapped, and the wrapper type wins for a plain or not-found inner error."""
    error_type, exc_type, _ = classify_exception(error)

    assert error_type == expected
    assert exc_type == type(error.__cause__).__name__


@pytest.mark.parametrize(
    ("status", "reason", "expected"),
    [
        ("Failed", "File C:\\a.txt could not be located", ErrorType.FILE_NOT_FOUND),
        ("TimeOut", "Live Response action status: TimeOut.", ErrorType.TIMEOUT),
        ("Cancelled", "Live Response action status: Cancelled.", ErrorType.CANCELLED),
        ("Failed", "Unexpected agent error", ErrorType.VENDOR_ERROR),
    ],
)
def test_classify_live_response_failure(status: str, reason: str, expected: ErrorType) -> None:
    """A finished Live Response action maps to FILE_NOT_FOUND, TIMEOUT, CANCELLED, or VENDOR_ERROR."""
    assert classify_live_response_failure(status, reason) == expected


def test_dominant_error_type_uses_enum_order() -> None:
    """The dominant error type is the one with the highest precedence, or None if there is none."""
    assert dominant_error_type(["FILE_NOT_FOUND", "UNKNOWN_ERROR", "TIMEOUT"]) == "UNKNOWN_ERROR"
    assert dominant_error_type([]) is None


def test_dominant_error_type_treats_unrecognized_value_as_unknown() -> None:
    """Unrecognized error-type strings rank as and return UNKNOWN_ERROR."""
    assert dominant_error_type(["NOT_AN_ENUM"]) == "UNKNOWN_ERROR"
    assert dominant_error_type(["FILE_NOT_FOUND", "NOT_AN_ENUM"]) == "UNKNOWN_ERROR"


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        (
            {"execution_state": ExecutionState.COMPLETED, "target_results": {"a": None}},
            "outcome=SUCCESS error_type=NONE execution_state=COMPLETED targets=1 failed=0 skipped=0",
        ),
        (
            {"execution_state": 0, "target_results": {"a": None, "b": "FILE_NOT_FOUND"}, "skipped": 1},
            "outcome=PARTIAL_SUCCESS error_type=FILE_NOT_FOUND execution_state=COMPLETED targets=2 failed=1 skipped=1",
        ),
        (
            {"execution_state": ExecutionState.TIMED_OUT, "target_results": {"a": "TIMEOUT"}},
            "outcome=FAILURE error_type=TIMEOUT execution_state=TIMEDOUT targets=1 failed=1 skipped=0",
        ),
        (
            {"execution_state": 0, "target_results": {}, "skipped": 2, "fallback_error_type": "INVALID_INPUT"},
            "outcome=FAILURE error_type=INVALID_INPUT execution_state=COMPLETED targets=0 failed=0 skipped=2",
        ),
        (
            {"execution_state": 0, "target_results": {}, "fallback_error_type": None},
            "outcome=FAILURE error_type=INVALID_INPUT execution_state=COMPLETED targets=0 failed=0 skipped=0",
        ),
        (
            {"execution_state": 0, "target_results": {"a": None}, "fallback_error_type": "INVALID_INPUT"},
            "outcome=SUCCESS error_type=NONE execution_state=COMPLETED targets=1 failed=0 skipped=0",
        ),
    ],
)
def test_build_action_result_summary(kwargs: dict[str, object], expected: str) -> None:
    """The summary line has the fixed field order and holds only enums and counts."""
    line = build_action_result_summary(ActionResultSummaryInput(**kwargs))

    assert SUMMARY_LINE_PATTERN.fullmatch(line)
    assert line == f"ACTION_RESULT_SUMMARY v=1 {expected} exc_type=NONE http_status=NONE"


def test_build_action_result_summary_with_run_error() -> None:
    """An exception that ends the run adds its error type, class name, HTTP status, and unfinished targets."""
    line = build_action_result_summary(
        ActionResultSummaryInput(
            execution_state=ExecutionState.FAILED,
            target_results={"a": None},
            unfinished=1,
            error=MicrosoftDefenderATPError("Forbidden", status_code=403),
        )
    )

    assert line == (
        "ACTION_RESULT_SUMMARY v=1 outcome=PARTIAL_SUCCESS error_type=PERMISSION_DENIED execution_state=FAILED "
        "targets=2 failed=1 skipped=0 exc_type=MicrosoftDefenderATPError http_status=403"
    )


def test_log_action_result_summary_logs_warn_on_failure() -> None:
    """If summary logging fails, the wrapper emits a warning with the error."""
    warnings: list[str] = []

    class _WarnOnlyLogger:
        def info(self, _: str) -> None:
            raise RuntimeError("logger error")

        def warn(self, message: str) -> None:
            warnings.append(message)

    log_action_result_summary(
        _WarnOnlyLogger(),
        lambda: ActionResultSummaryInput(execution_state=ExecutionState.COMPLETED, target_results={"a": None}),
    )

    assert warnings == ["Failed to log action result summary: logger error"]


def test_log_action_result_summary_never_raises() -> None:
    """If both info and warn raise, the wrapper still returns without raising."""

    class _BrokenLogger:
        def info(self, _: str) -> None:
            raise RuntimeError("logger error")

        def warn(self, _: str) -> None:
            raise RuntimeError("warn error")

    log_action_result_summary(
        _BrokenLogger(),
        lambda: ActionResultSummaryInput(execution_state=ExecutionState.COMPLETED, target_results={"a": None}),
    )


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (MockResponse({"error": {"message": "Forbidden"}}, status_code=403), "Failed to fetch. Forbidden"),
        (MockResponse(["unexpected"], status_code=502), "Failed to fetch"),
        (MockResponse("not json", status_code=500), "Failed to fetch: "),
        (MockResponse({}, status_code=429), "Action ran into rate limiting. Please try again in a few minutes."),
    ],
)
def test_validate_response_keeps_status_code(response: MockResponse, message: str) -> None:
    """The raised error keeps the HTTP status code for JSON, non-JSON, and rate-limit responses."""
    with pytest.raises(MicrosoftDefenderATPError) as error:
        MicrosoftDefenderATPManager._validate_response(response, "Failed to fetch")

    assert error.value.status_code == response.status_code
    assert str(error.value).startswith(message)


def test_scoped_summary_logger_logs_completed_and_error_states() -> None:
    """ScopedSummaryLogger computes targets, skipped, and unfinished counts for normal and error runs."""
    logger = Logger()
    entities = [
        create_entity("host1", type_=EntityTypesEnum.HOST_NAME),
        create_entity("host2", type_=EntityTypesEnum.HOST_NAME),
        create_entity("a" * 64, type_=EntityTypesEnum.FILE_HASH),
    ]
    siemplify = SimpleNamespace(target_entities=entities, LOGGER=logger)
    summary = ScopedSummaryLogger(siemplify, MACHINE_ENTITY_TYPES, None)
    summary.target_results["host1"] = None

    summary.log(ExecutionState.COMPLETED)
    summary.log(ExecutionState.FAILED, RuntimeError("boom"))

    assert logger.log_rows == [
        (
            "ACTION_RESULT_SUMMARY v=1 outcome=SUCCESS error_type=NONE execution_state=COMPLETED "
            "targets=1 failed=0 skipped=1 exc_type=NONE http_status=NONE"
        ),
        (
            "ACTION_RESULT_SUMMARY v=1 outcome=PARTIAL_SUCCESS error_type=UNKNOWN_ERROR execution_state=FAILED "
            "targets=2 failed=1 skipped=1 exc_type=RuntimeError http_status=NONE"
        ),
    ]


def test_endpoint_failure_tracker_keeps_error_status_and_saved_type() -> None:
    """EndpointFailureTracker stores key, saved error_type, classifier exc_type, and HTTP status >= 400."""
    tracker = EndpointFailureTracker()
    tracker.record(
        "k1",
        ErrorType.VENDOR_ERROR,
        MicrosoftDefenderATPError("Forbidden", status_code=403),
    )

    assert tracker.surviving({"k1": ErrorType.VENDOR_ERROR}.get) == [
        EndpointFailure("k1", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 403),
    ]


def test_endpoint_failure_tracker_drops_status_below_400() -> None:
    """EndpointFailureTracker clears HTTP status codes below 400."""
    tracker = EndpointFailureTracker()
    tracker.record(
        "k1",
        ErrorType.VENDOR_ERROR,
        MicrosoftDefenderATPError("Unexpected 200 payload", status_code=200),
    )

    assert tracker.surviving({"k1": ErrorType.VENDOR_ERROR}.get) == [
        EndpointFailure("k1", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", None),
    ]


def test_endpoint_failure_tracker_discard_and_peer_survival() -> None:
    """Discarding a recovered key leaves the surviving peer failure for summary selection."""
    tracker = EndpointFailureTracker()
    tracker.record("k1", ErrorType.VENDOR_ERROR, MicrosoftDefenderATPError("err", status_code=500))
    tracker.discard("k1")
    tracker.record("k2", ErrorType.VENDOR_ERROR, MicrosoftDefenderATPError("err", status_code=502))

    line = build_action_result_summary(
        ActionResultSummaryInput(
            execution_state=ExecutionState.COMPLETED,
            target_results={"k1": None, "k2": ErrorType.VENDOR_ERROR},
            endpoint_failures=tracker.surviving({"k1": None, "k2": ErrorType.VENDOR_ERROR}.get),
        )
    )

    assert line == (
        "ACTION_RESULT_SUMMARY v=1 outcome=PARTIAL_SUCCESS error_type=VENDOR_ERROR execution_state=COMPLETED "
        "targets=2 failed=1 skipped=0 exc_type=MicrosoftDefenderATPError http_status=502"
    )


def test_endpoint_failure_tracker_replaces_in_write_order() -> None:
    """Re-recording a key pops its old record and inserts the new one at the end."""
    tracker = EndpointFailureTracker()
    tracker.record("k1", ErrorType.VENDOR_ERROR, MicrosoftDefenderATPError("err", status_code=500))
    tracker.record("k2", ErrorType.VENDOR_ERROR, MicrosoftDefenderATPError("err", status_code=503))
    tracker.record("k1", ErrorType.VENDOR_ERROR, MicrosoftDefenderATPError("err", status_code=502))

    surviving = tracker.surviving({"k1": ErrorType.VENDOR_ERROR, "k2": ErrorType.VENDOR_ERROR}.get)
    assert surviving == [
        EndpointFailure("k2", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 503),
        EndpointFailure("k1", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 502),
    ]


def test_endpoint_failure_tracker_surviving_drops_mismatched_saved_type() -> None:
    """Even without discard, surviving drops records whose final saved type no longer matches."""
    tracker = EndpointFailureTracker()
    tracker.record("k1", ErrorType.VENDOR_ERROR, MicrosoftDefenderATPError("err", status_code=500))
    tracker.record("k2", ErrorType.VENDOR_ERROR, MicrosoftDefenderATPError("err", status_code=502))

    surviving = tracker.surviving({"k1": ErrorType.ENDPOINT_NOT_FOUND, "k2": ErrorType.VENDOR_ERROR}.get)
    assert surviving == [
        EndpointFailure("k2", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 502),
    ]


def test_endpoint_failure_tracker_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """record, discard, and surviving swallow all errors and never raise."""
    monkeypatch.setattr(
        "microsoft_defender_atp.core.UtilsManager.classify_exception",
        lambda _: (_ for _ in ()).throw(RuntimeError("classifier boom")),
    )
    tracker = EndpointFailureTracker()
    tracker.record("k1", ErrorType.VENDOR_ERROR, RuntimeError("endpoint boom"))
    tracker.discard(["unhashable"])  # type: ignore[arg-type]
    assert tracker.surviving(lambda _: (_ for _ in ()).throw(RuntimeError("lookup boom"))) == []

    monkeypatch.undo()
    tracker.record("k1", ErrorType.VENDOR_ERROR, MicrosoftDefenderATPError("err", status_code=500))
    assert tracker.surviving(lambda _: (_ for _ in ()).throw(RuntimeError("lookup boom"))) == []


def test_get_summary_scope_from_ids_handles_tuples_strings_missing_and_errors() -> None:
    """get_summary_scope_from_ids handles tuples, old strings, missing attribute, override, and errors."""
    tuple_ctx = SimpleNamespace(
        target_entity_ids=[("k1", EntityTypesEnum.HOST_NAME.value), ("k2", EntityTypesEnum.FILE_HASH.value)]
    )
    assert get_summary_scope_from_ids(tuple_ctx, MACHINE_ENTITY_TYPES) == (1, 1)
    assert get_summary_scope_from_ids(tuple_ctx, MACHINE_ENTITY_TYPES, "mid") == (1, 0)

    old_ctx = SimpleNamespace(target_entity_ids=["k1", "k2"])
    assert get_summary_scope_from_ids(old_ctx, MACHINE_ENTITY_TYPES) == (2, 0)

    assert get_summary_scope_from_ids(SimpleNamespace(), MACHINE_ENTITY_TYPES) == (0, 0)

    class _RaisingCtx:
        @property
        def target_entity_ids(self) -> list[object]:
            raise RuntimeError("boom")

    assert get_summary_scope_from_ids(_RaisingCtx(), MACHINE_ENTITY_TYPES) == (0, 0)


@pytest.mark.parametrize(
    ("failures", "expected_exc", "expected_status"),
    [
        (
            [
                EndpointFailure("a", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 500),
                EndpointFailure("b", ErrorType.VENDOR_ERROR, "DefenderException", None),
            ],
            "MicrosoftDefenderATPError",
            "500",
        ),
        (
            [
                EndpointFailure("a", ErrorType.VENDOR_ERROR, "DefenderException", None),
                EndpointFailure("b", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 500),
            ],
            "DefenderException",
            "NONE",
        ),
        (
            [
                EndpointFailure("a", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 502),
                EndpointFailure("b", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 503),
            ],
            "MicrosoftDefenderATPError",
            "502",
        ),
        (
            [
                EndpointFailure("a", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 503),
                EndpointFailure("b", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 502),
            ],
            "MicrosoftDefenderATPError",
            "503",
        ),
    ],
)
def test_build_action_result_summary_first_matching_endpoint_failure(
    failures: list[EndpointFailure],
    expected_exc: str,
    expected_status: str,
) -> None:
    """When there is no run error, exc_type and http_status come from the first failure matching error_type."""
    line = build_action_result_summary(
        ActionResultSummaryInput(
            execution_state=ExecutionState.COMPLETED,
            target_results={"a": ErrorType.VENDOR_ERROR, "b": ErrorType.VENDOR_ERROR},
            endpoint_failures=failures,
        )
    )

    assert line == (
        "ACTION_RESULT_SUMMARY v=1 outcome=FAILURE error_type=VENDOR_ERROR execution_state=COMPLETED "
        f"targets=2 failed=2 skipped=0 exc_type={expected_exc} http_status={expected_status}"
    )


def test_build_action_result_summary_older_higher_priority_reason_stays_none() -> None:
    """A higher-precedence target error without a matching fresh exception reports NONE/NONE."""
    line = build_action_result_summary(
        ActionResultSummaryInput(
            execution_state=ExecutionState.COMPLETED,
            target_results={"a": ErrorType.AUTHENTICATION_FAILED, "b": ErrorType.VENDOR_ERROR},
            endpoint_failures=[EndpointFailure("b", ErrorType.VENDOR_ERROR, "MicrosoftDefenderATPError", 500)],
        )
    )

    assert line == (
        "ACTION_RESULT_SUMMARY v=1 outcome=FAILURE error_type=AUTHENTICATION_FAILED execution_state=COMPLETED "
        "targets=2 failed=2 skipped=0 exc_type=NONE http_status=NONE"
    )


def test_build_action_result_summary_run_error_wins_over_endpoint_failure() -> None:
    """A run-ending exception supplies exc_type and http_status even if an endpoint error dominates."""
    line = build_action_result_summary(
        ActionResultSummaryInput(
            execution_state=ExecutionState.FAILED,
            target_results={"a": ErrorType.AUTHENTICATION_FAILED},
            unfinished=1,
            error=RuntimeError("crash"),
            endpoint_failures=[
                EndpointFailure("a", ErrorType.AUTHENTICATION_FAILED, "MicrosoftDefenderATPError", 401),
            ],
        )
    )

    assert line == (
        "ACTION_RESULT_SUMMARY v=1 outcome=FAILURE error_type=AUTHENTICATION_FAILED execution_state=FAILED "
        "targets=2 failed=2 skipped=0 exc_type=RuntimeError http_status=NONE"
    )


def test_build_action_result_summary_run_error_type_override() -> None:
    """run_error_type overrides the reported run error type while keeping exc_type and http_status from error."""
    line = build_action_result_summary(
        ActionResultSummaryInput(
            execution_state=ExecutionState.FAILED,
            target_results={},
            unfinished=1,
            error=Exception("Missing mandatory parameter Api Root"),
            run_error_type=ErrorType.CONFIGURATION_ERROR,
        )
    )

    assert line == (
        "ACTION_RESULT_SUMMARY v=1 outcome=FAILURE error_type=CONFIGURATION_ERROR execution_state=FAILED "
        "targets=1 failed=1 skipped=0 exc_type=Exception http_status=NONE"
    )


def test_build_action_result_summary_timeout_marker_stays_none() -> None:
    """The IN_PROGRESS timeout marker never fills exc_type or http_status from endpoint_failures."""
    line = build_action_result_summary(
        ActionResultSummaryInput(
            execution_state=ExecutionState.IN_PROGRESS,
            target_results={"a": ErrorType.TIMEOUT},
            error_type=ErrorType.TIMEOUT,
            endpoint_failures=[EndpointFailure("a", ErrorType.TIMEOUT, "TimeoutError", None)],
        )
    )

    assert line == (
        "ACTION_RESULT_SUMMARY v=1 outcome=FAILURE error_type=TIMEOUT execution_state=IN_PROGRESS "
        "targets=1 failed=1 skipped=0 exc_type=NONE http_status=NONE"
    )
