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

"""Unit tests for the failure reason and action summary helpers of FireEyeHX."""

from __future__ import annotations

import dataclasses
from unittest.mock import MagicMock, patch

import pytest
import requests
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED, EXECUTION_STATE_INPROGRESS
from soar_sdk.SiemplifyUtils import unix_now

from ..core import UtilsManager as utils
from ..core.FireEyeHXManager import FireEyeHXManager, FireEyeHXManagerError, FireEyeHXNotFoundError
from .common import SUMMARY_PATTERN, make_entity


def make_response(status_code: int, body: bytes = b"{}") -> requests.Response:
    """Build an HTTP response.

    Args:
        status_code: The HTTP status code.
        body: The response body.

    Returns:
        The response.
    """
    response = requests.Response()
    response.status_code = status_code
    response._content = body
    return response


def make_manager() -> FireEyeHXManager:
    """Build a manager without a login request.

    Returns:
        The manager.
    """
    with patch.object(FireEyeHXManager, "get_token", return_value="token"):
        return FireEyeHXManager(api_root="https://hx.example.com", username="user", password="password")


def make_action(deadline: int) -> MagicMock:
    """Build an action object with an async deadline.

    Args:
        deadline: The async deadline in Unix milliseconds.

    Returns:
        The action object.
    """
    siemplify = MagicMock()
    siemplify.async_total_duration_deadline = deadline
    siemplify.async_polling_interval_in_sec = 30
    return siemplify


class TestClassifyException:
    """Tests for the mapping of failure signals to error types."""

    @pytest.mark.parametrize(
        ("error", "expected"),
        [
            (FireEyeHXNotFoundError("x", status_code=404, error_type="ENDPOINT_NOT_FOUND"), "ENDPOINT_NOT_FOUND"),
            (FireEyeHXNotFoundError("x", status_code=404, error_type="ENDPOINT_UNAVAILABLE"), "ENDPOINT_UNAVAILABLE"),
            (FireEyeHXManagerError("x", status_code=405, error_type="UNSUPPORTED_ENDPOINT"), "UNSUPPORTED_ENDPOINT"),
            (FireEyeHXManagerError("x", status_code=401), "AUTHENTICATION_FAILED"),
            (FireEyeHXManagerError("x", status_code=403), "PERMISSION_DENIED"),
            (FireEyeHXManagerError("x", status_code=429), "RATE_LIMITED"),
            (FireEyeHXManagerError("x", status_code=500), "VENDOR_ERROR"),
            (FireEyeHXNotFoundError("x", status_code=404), "VENDOR_ERROR"),
            (
                FireEyeHXManagerError(
                    "Authentication failed. No X-FeApi-Token found.",
                    error_type="AUTHENTICATION_FAILED",
                ),
                "AUTHENTICATION_FAILED",
            ),
            (FireEyeHXManagerError("x"), "VENDOR_ERROR"),
            (requests.ConnectionError("refused"), "CONNECTION_ERROR"),
            (requests.exceptions.SSLError("bad certificate"), "CONNECTION_ERROR"),
            (requests.Timeout("timed out"), "CONNECTION_ERROR"),
            (ValueError("unexpected"), "UNKNOWN_ERROR"),
        ],
    )
    def test_error_type_by_exception(self, error: Exception, expected: str) -> None:
        """Verifies that each exception maps to its error type."""
        error_type, exc_type, _ = utils.classify_exception(error)

        assert error_type == expected
        assert exc_type == type(error).__name__

    def test_http_status_from_status_code(self) -> None:
        """Verifies that the status_code of a manager error is the HTTP status."""
        assert utils.classify_exception(FireEyeHXManagerError("x", status_code=403)) == (
            "PERMISSION_DENIED",
            "FireEyeHXManagerError",
            403,
        )

    def test_http_error_5xx_without_vendor_class(self) -> None:
        """Verifies that a bare HTTPError with a 5xx status maps to VENDOR_ERROR."""
        error = requests.HTTPError(response=make_response(503))

        assert utils.classify_exception(error) == ("VENDOR_ERROR", "HTTPError", 503)

    def test_wrapped_error_is_unwrapped(self) -> None:
        """Verifies that a generic wrapper is classified by its cause."""
        try:
            raise RuntimeError("wrapper") from requests.ConnectionError("refused")
        except RuntimeError as error:
            assert utils.classify_exception(error) == ("CONNECTION_ERROR", "ConnectionError", None)

    def test_implicitly_chained_error_is_unwrapped(self) -> None:
        """Verifies that an implicitly chained wrapper without 'from' is classified by its context."""
        error = RuntimeError("wrapper")
        error.__context__ = requests.ConnectionError("refused")

        assert utils.classify_exception(error) == ("CONNECTION_ERROR", "ConnectionError", None)


class TestSummaryLine:
    """Tests for the precedence and the format of the summary line."""

    def test_dominant_error_type_uses_member_order(self) -> None:
        """Verifies that the error type with the highest precedence wins."""
        assert utils.dominant_error_type(["FILE_NOT_FOUND", "AUTHENTICATION_FAILED", "TIMEOUT"]) == (
            "AUTHENTICATION_FAILED"
        )
        assert utils.dominant_error_type([]) == "NONE"

    def test_dominant_error_type_handles_unknown_string(self) -> None:
        """Verifies that an unknown error type ranks as and returns UNKNOWN_ERROR."""
        assert utils.dominant_error_type(["CUSTOM_ERROR", "TIMEOUT"]) == "UNKNOWN_ERROR"
        assert utils.dominant_error_type(["CUSTOM_ERROR", "AUTHENTICATION_FAILED"]) == "AUTHENTICATION_FAILED"
        assert utils.dominant_error_type(["CUSTOM_ERROR"]) == "UNKNOWN_ERROR"

    def test_partial_success_line(self) -> None:
        """Verifies the exact format of a line with one success and one failure."""
        line = utils.build_action_result_summary(
            EXECUTION_STATE_COMPLETED,
            utils.SummaryCounts(2, 1, ["ENDPOINT_NOT_FOUND"]),
        )

        assert line == (
            "ACTION_RESULT_SUMMARY v=1 outcome=PARTIAL_SUCCESS error_type=ENDPOINT_NOT_FOUND "
            "execution_state=COMPLETED targets=2 failed=1 skipped=0 exc_type=NONE http_status=NONE"
        )
        assert SUMMARY_PATTERN.match(line)

    def test_zero_targets_line_uses_fallback(self) -> None:
        """Verifies that a run with no targets and no exception reports the fallback reason."""
        line = utils.build_action_result_summary(
            EXECUTION_STATE_COMPLETED,
            utils.SummaryCounts(0, 0),
            utils.SummaryRunContext(fallback_error_type="INVALID_INPUT"),
        )

        assert "outcome=FAILURE error_type=INVALID_INPUT" in line
        assert "targets=0 failed=0 skipped=0" in line

    def test_default_invalid_input_when_nothing_succeeded(self) -> None:
        """Verify default INVALID_INPUT when succeeded is 0 and no failure reason is present."""
        zero_target_line = utils.build_action_result_summary(EXECUTION_STATE_COMPLETED, utils.SummaryCounts(0, 0))
        skipped_line = utils.build_action_result_summary(
            EXECUTION_STATE_COMPLETED,
            utils.SummaryCounts(0, 0, skipped=1),
        )

        assert SUMMARY_PATTERN.match(zero_target_line)
        assert "outcome=FAILURE error_type=INVALID_INPUT" in zero_target_line
        assert SUMMARY_PATTERN.match(skipped_line)
        assert "outcome=FAILURE error_type=INVALID_INPUT" in skipped_line
        assert "targets=0 failed=0 skipped=1" in skipped_line

    def test_fallback_error_type_ignored_when_succeeded(self) -> None:
        """Verify fallback_error_type is ignored when at least one target succeeded."""
        context = utils.SummaryRunContext(fallback_error_type="INVALID_INPUT")
        success_line = utils.build_action_result_summary(EXECUTION_STATE_COMPLETED, utils.SummaryCounts(1, 1), context)
        partial_line = utils.build_action_result_summary(
            EXECUTION_STATE_COMPLETED,
            utils.SummaryCounts(2, 1, ["ENDPOINT_NOT_FOUND"]),
            context,
        )

        assert SUMMARY_PATTERN.match(success_line)
        assert "outcome=SUCCESS error_type=NONE" in success_line
        assert SUMMARY_PATTERN.match(partial_line)
        assert "outcome=PARTIAL_SUCCESS error_type=ENDPOINT_NOT_FOUND" in partial_line

    def test_run_error_line(self) -> None:
        """Verifies that the exception that ended the run decides the error type and HTTP status."""
        line = utils.build_action_result_summary(
            EXECUTION_STATE_FAILED,
            utils.SummaryCounts(1, 0),
            utils.SummaryRunContext(error=FireEyeHXManagerError("x", status_code=401)),
        )

        assert line == (
            "ACTION_RESULT_SUMMARY v=1 outcome=FAILURE error_type=AUTHENTICATION_FAILED "
            "execution_state=FAILED targets=1 failed=1 skipped=0 exc_type=FireEyeHXManagerError http_status=401"
        )

    def test_run_error_counts_unfinished_without_resetting_skipped(self) -> None:
        """Verify unfinished targets become failed on run error while skipped entities remain skipped."""
        line = utils.build_action_result_summary(
            EXECUTION_STATE_FAILED,
            utils.SummaryCounts(2, 1, skipped=3),
            utils.SummaryRunContext(error=FireEyeHXManagerError("x", status_code=401)),
        )

        assert line == (
            "ACTION_RESULT_SUMMARY v=1 outcome=PARTIAL_SUCCESS error_type=AUTHENTICATION_FAILED "
            "execution_state=FAILED targets=2 failed=1 skipped=3 exc_type=FireEyeHXManagerError http_status=401"
        )

    def test_log_counts_with_and_without_skipped(self) -> None:
        """Verify log_action_result_summary logs the skipped count of the counts, with 0 as the default."""
        siemplify = MagicMock()

        utils.log_action_result_summary(siemplify, EXECUTION_STATE_COMPLETED, lambda: utils.SummaryCounts(1, 1))
        utils.log_action_result_summary(
            siemplify,
            EXECUTION_STATE_COMPLETED,
            lambda: utils.SummaryCounts(1, 1, skipped=2),
        )

        first_line = siemplify.LOGGER.info.call_args_list[0].args[0]
        second_line = siemplify.LOGGER.info.call_args_list[1].args[0]
        assert "targets=1 failed=0 skipped=0" in first_line
        assert "targets=1 failed=0 skipped=2" in second_line

    def test_log_skips_in_progress(self) -> None:
        """Verifies that no line is logged on an in-progress poll."""
        siemplify = MagicMock()

        utils.log_action_result_summary(siemplify, EXECUTION_STATE_INPROGRESS, lambda: utils.SummaryCounts(1, 0))

        siemplify.LOGGER.info.assert_not_called()

    def test_log_never_raises(self) -> None:
        """Verifies that a failure while counting or logging warns safely and does not raise."""
        siemplify = MagicMock()
        siemplify.LOGGER.info.side_effect = RuntimeError("logger down")

        utils.log_action_result_summary(siemplify, EXECUTION_STATE_COMPLETED, lambda: utils.SummaryCounts(1, 1))
        utils.log_action_result_summary(siemplify, EXECUTION_STATE_COMPLETED, lambda: 1 / 0)
        assert siemplify.LOGGER.warn.call_count == 2

        siemplify.LOGGER.warn.side_effect = RuntimeError("warn down")
        utils.log_action_result_summary(siemplify, EXECUTION_STATE_COMPLETED, lambda: 1 / 0)


class TestTimeoutMarker:
    """Tests for the one-shot timeout marker."""

    def test_marker_logged_once_near_deadline(self) -> None:
        """Verifies that the marker is logged once and the flag is saved in the state."""
        siemplify = make_action(unix_now() + 10_000)
        state: dict[str, bool] = {}

        utils.log_timeout_marker_once(siemplify, state, lambda: utils.SummaryCounts(1, 0, ["TIMEOUT"]))
        utils.log_timeout_marker_once(siemplify, state, lambda: utils.SummaryCounts(1, 0, ["TIMEOUT"]))

        siemplify.LOGGER.info.assert_called_once()
        line = siemplify.LOGGER.info.call_args[0][0]
        assert SUMMARY_PATTERN.match(line)
        assert "error_type=TIMEOUT execution_state=IN_PROGRESS" in line
        assert state[utils.TIMEOUT_MARKER_LOGGED_KEY] is True

    def test_no_marker_far_from_deadline(self) -> None:
        """Verifies that no marker is logged when the deadline is far away or unknown."""
        siemplify = make_action(unix_now() + 3_600_000)
        state: dict[str, bool] = {}

        utils.log_timeout_marker_once(siemplify, state, lambda: utils.SummaryCounts(1, 0, ["TIMEOUT"]))
        siemplify.async_total_duration_deadline = 0
        utils.log_timeout_marker_once(siemplify, state, lambda: utils.SummaryCounts(1, 0, ["TIMEOUT"]))

        siemplify.LOGGER.info.assert_not_called()
        assert state == {}

    def test_marker_never_raises(self) -> None:
        """Verifies that a failure while building the marker warns safely and does not raise."""
        siemplify = make_action(unix_now() + 10_000)

        utils.log_timeout_marker_once(siemplify, {}, lambda: 1 / 0)

        siemplify.LOGGER.info.assert_not_called()
        siemplify.LOGGER.warn.assert_called_once()

        siemplify.LOGGER.warn.side_effect = RuntimeError("warn down")
        utils.log_timeout_marker_once(siemplify, {}, lambda: 1 / 0)

    def test_marker_keeps_skipped_count(self) -> None:
        """Verify log_timeout_marker_once logs the skipped count of the counts."""
        siemplify = make_action(unix_now() + 10_000)

        utils.log_timeout_marker_once(siemplify, {}, lambda: utils.SummaryCounts(1, 0, ["TIMEOUT"], 2))

        line = siemplify.LOGGER.info.call_args[0][0]
        assert SUMMARY_PATTERN.match(line)
        assert "targets=1 failed=1 skipped=2" in line


class TestSummaryCounts:
    """Tests for the target counts of the actions."""

    def test_operation_counts(self) -> None:
        """Verifies the counts of processed targets and of targets that were not processed."""
        operation_results = {
            "a": {"result": "success"},
            "b": {"result": "failure", "error_type": "ENDPOINT_NOT_FOUND"},
            "c": {"result": "failure"},
        }

        assert utils.get_operation_summary_counts(operation_results) == utils.SummaryCounts(
            3,
            1,
            ["ENDPOINT_NOT_FOUND", "UNKNOWN_ERROR"],
        )
        assert utils.get_operation_summary_counts(operation_results, 4, "TIMEOUT") == utils.SummaryCounts(
            4,
            1,
            ["ENDPOINT_NOT_FOUND", "UNKNOWN_ERROR", "TIMEOUT"],
        )
        assert dataclasses.replace(utils.get_operation_summary_counts(operation_results), skipped=2).skipped == 2

    def test_lookup_failure_without_entities(self) -> None:
        """Verifies that no target is in scope if no entity can be looked up."""
        entities = [make_entity("u", "USERUNIQNAME")]

        assert utils.get_agent_lookup_failure_counts(entities, []) == utils.SummaryCounts(0, 0)
        assert utils.get_agent_lookup_failure_counts(entities, [], 1) == utils.SummaryCounts(0, 0, skipped=1)

    def test_lookup_failure_not_found(self) -> None:
        """Verifies that an empty lookup reports ENDPOINT_NOT_FOUND."""
        assert utils.get_agent_lookup_failure_counts([make_entity("h", "HOSTNAME")], []) == utils.SummaryCounts(
            1,
            0,
            ["ENDPOINT_NOT_FOUND"],
        )

    def test_lookup_failure_keeps_lookup_error(self) -> None:
        """Verifies that a failed lookup request wins over ENDPOINT_NOT_FOUND."""
        errors = [requests.ConnectionError("refused")]

        assert utils.get_agent_lookup_failure_counts([make_entity("h", "HOSTNAME")], errors) == utils.SummaryCounts(
            1,
            0,
            ["CONNECTION_ERROR"],
        )

    def test_count_skipped_entities(self) -> None:
        """Verify count_skipped_entities counts the entities of unsupported types."""
        entities = [make_entity("h", "HOSTNAME"), make_entity("u", "USERUNIQNAME"), make_entity("f", "FILENAME")]

        assert utils.count_skipped_entities(entities, utils.AGENT_LOOKUP_ENTITY_TYPES) == 2
        assert utils.count_skipped_entities([], utils.AGENT_LOOKUP_ENTITY_TYPES) == 0

    def test_get_target_scope_counts(self) -> None:
        """Verify get_target_scope_counts handles Agent Id override, None, generators, and mixed entities."""
        entities = [make_entity("h", "HOSTNAME"), make_entity("u", "USERUNIQNAME")]

        assert utils.get_target_scope_counts(None, "agent-1") == (True, 1, 0)
        assert utils.get_target_scope_counts(None) == (False, 0, 0)
        assert utils.get_target_scope_counts(entity for entity in entities) == (False, 1, 1)

    def test_log_operation_result_summary_agent_id_skips_target_entities(self) -> None:
        """Verify Agent Id skips reading target_entities and handles None or generator entities."""

        class GuardedAction:
            """Action stub whose target_entities raises if read."""

            LOGGER = MagicMock()

            @property
            def target_entities(self) -> list[MagicMock]:
                raise AssertionError("target_entities should not be read when Agent Id is set")

        guarded = GuardedAction()
        scope = utils.OperationSummaryScope({"agent-1": {"result": "success"}}, agent_id_param="agent-1")
        utils.log_operation_result_summary(guarded, EXECUTION_STATE_COMPLETED, scope)
        [line] = [call.args[0] for call in guarded.LOGGER.info.call_args_list]
        assert line == (
            "ACTION_RESULT_SUMMARY v=1 outcome=SUCCESS error_type=NONE "
            "execution_state=COMPLETED targets=1 failed=0 skipped=0 exc_type=NONE http_status=NONE"
        )

        none_entities = MagicMock(target_entities=None)
        utils.log_operation_result_summary(
            none_entities,
            EXECUTION_STATE_COMPLETED,
            utils.OperationSummaryScope(agent_id_param="agent-1"),
        )
        [none_override_line] = [call.args[0] for call in none_entities.LOGGER.info.call_args_list]
        assert "targets=1 failed=0 skipped=0" in none_override_line

        mixed = [make_entity("h", "HOSTNAME"), make_entity("u", "USERUNIQNAME")]
        gen_entities = MagicMock(target_entities=(entity for entity in mixed))
        utils.log_operation_result_summary(
            gen_entities,
            EXECUTION_STATE_COMPLETED,
            utils.OperationSummaryScope({"h": {"result": "success"}}),
        )
        [gen_line] = [call.args[0] for call in gen_entities.LOGGER.info.call_args_list]
        assert "outcome=SUCCESS error_type=NONE execution_state=COMPLETED targets=1 failed=0 skipped=1" in gen_line


class TestManagerErrors:
    """Tests for the status code and failure reason of manager errors."""

    @pytest.mark.parametrize(
        ("status_code", "body", "error_class", "expected"),
        [
            (404, b"Host not found", FireEyeHXNotFoundError, "ENDPOINT_NOT_FOUND"),
            (404, b"Device not found", FireEyeHXNotFoundError, "ENDPOINT_UNAVAILABLE"),
            (404, b"Not here", FireEyeHXNotFoundError, None),
            (405, b"", FireEyeHXManagerError, "UNSUPPORTED_ENDPOINT"),
        ],
    )
    def test_create_file_acquisition_errors(
        self,
        status_code: int,
        body: bytes,
        error_class: type[Exception],
        expected: str | None,
    ) -> None:
        """Verifies that each create acquisition failure keeps its message and gets its reason."""
        manager = make_manager()
        manager.session.post = MagicMock(return_value=make_response(status_code, body))

        with pytest.raises(error_class) as raised:
            manager.create_file_acquisition("agent-1", "C:\\temp", "a.exe")

        assert str(raised.value).startswith(f"HTTP Error {status_code}")
        assert raised.value.status_code == status_code
        assert raised.value.error_type == expected

    def test_validate_response_not_found_reason(self) -> None:
        """Verifies that a host-scoped HTTP 404 reports ENDPOINT_NOT_FOUND."""
        manager = make_manager()
        manager.session.post = MagicMock(return_value=make_response(404, b'{"message": "Host not found"}'))

        with pytest.raises(FireEyeHXNotFoundError) as raised:
            manager.contain_host_by_id("agent-1")

        assert str(raised.value) == "Unable to contain host agent-1: Host not found"
        assert utils.classify_exception(raised.value) == ("ENDPOINT_NOT_FOUND", "FireEyeHXNotFoundError", 404)

    @pytest.mark.parametrize(
        ("body", "expected_attr", "expected_classified"),
        [
            (b'{"details": [{"message": "Host not found"}]}', "ENDPOINT_NOT_FOUND", "ENDPOINT_NOT_FOUND"),
            (
                b'{"details": [], "route": "/hx/api/v3/hosts/agent_id/containment", "message": "Not Found"}',
                "ENDPOINT_NOT_FOUND",
                "ENDPOINT_NOT_FOUND",
            ),
            (b'{"details": [{"message": "Containment state not found"}]}', None, "VENDOR_ERROR"),
        ],
    )
    def test_validate_response_404_details(
        self,
        body: bytes,
        expected_attr: str | None,
        expected_classified: str,
    ) -> None:
        """Verify HTTP 404 details map Host not found or host-scoped empty details to ENDPOINT_NOT_FOUND.

        Args:
            body: Raw JSON error response body.
            expected_attr: Expected error_type attribute on the raised FireEyeHXNotFoundError.
            expected_classified: Expected error_type returned by classify_exception.
        """
        manager = make_manager()
        manager.session.get = MagicMock(return_value=make_response(404, body))

        with pytest.raises(FireEyeHXNotFoundError) as raised:
            manager.get_containment_status("agent-1")

        assert raised.value.status_code == 404
        assert raised.value.error_type == expected_attr
        assert utils.classify_exception(raised.value) == (expected_classified, "FireEyeHXNotFoundError", 404)

    def test_validate_response_404_empty_details_not_host_scoped(self) -> None:
        """Verify non-host-scoped HTTP 404 with empty details stays VENDOR_ERROR."""
        body = b'{"details": [], "message": "Not Found"}'

        with pytest.raises(FireEyeHXNotFoundError) as raised:
            FireEyeHXManager.validate_response(make_response(404, body), "Unable to get alerts")

        assert raised.value.status_code == 404
        assert raised.value.error_type is None
        assert utils.classify_exception(raised.value) == ("VENDOR_ERROR", "FireEyeHXNotFoundError", 404)

    def test_validate_response_status_code(self) -> None:
        """Verifies that other HTTP errors keep their status code."""
        manager = make_manager()
        manager.session.delete = MagicMock(return_value=make_response(403, b'{"message": "Forbidden"}'))

        with pytest.raises(FireEyeHXManagerError) as raised:
            manager.cancel_containment_by_id("agent-1")

        assert utils.classify_exception(raised.value)[0] == "PERMISSION_DENIED"
        assert raised.value.status_code == 403

    def test_host_name_lookup_not_found(self) -> None:
        """Verifies that an empty host search raises a not-found error with its old message."""
        manager = make_manager()
        manager.get_hosts = MagicMock(return_value=[])

        with pytest.raises(FireEyeHXNotFoundError, match=r"^Host host-1 was not found\.$") as raised:
            manager.get_host_by_name("host-1")

        assert raised.value.error_type == "ENDPOINT_NOT_FOUND"

    def test_host_name_lookup_keeps_request_error(self) -> None:
        """Verifies that a failed host search is not reported as not found."""
        manager = make_manager()
        manager.get_hosts = MagicMock(side_effect=requests.ConnectionError("refused"))

        with pytest.raises(requests.ConnectionError):
            manager.get_host_by_name("host-1")

    def test_resolve_continues_after_failed_lookup(self) -> None:
        """Verifies that one failed host-name lookup does not stop the lookup of the next entities."""
        manager = make_manager()
        host = MagicMock(_id="agent-2")
        manager.get_hosts = MagicMock(side_effect=[requests.ConnectionError("refused"), [host]])
        entities = [make_entity("host-1", "HOSTNAME"), make_entity("host-2", "HOSTNAME")]

        assert manager.resolve_agent_id_from_entities(entities) == "agent-2"
        assert [type(error) for error in manager.lookup_errors] == [requests.ConnectionError]

    def test_resolve_address_records_not_found_lookup_error(self) -> None:
        """Verify ADDRESS resolution records FireEyeHXNotFoundError in lookup_errors and continues."""
        not_found_error = FireEyeHXNotFoundError("Unable to get hosts: Route not found", status_code=404)
        host = MagicMock(_id="agent-2", primary_ip_address="10.0.0.2", last_poll_timestamp=1)

        manager = make_manager()
        manager.get_hosts = MagicMock(side_effect=[not_found_error, [host]])
        entities = [make_entity("10.0.0.1", "ADDRESS"), make_entity("10.0.0.2", "ADDRESS")]

        assert manager.resolve_agent_id_from_entities(entities) == "agent-2"
        assert manager.lookup_errors == [not_found_error]

        failing_manager = make_manager()
        failing_manager.get_hosts = MagicMock(side_effect=not_found_error)
        single_entity = [make_entity("10.0.0.1", "ADDRESS")]

        assert failing_manager.resolve_agent_id_from_entities(single_entity) is None
        assert failing_manager.lookup_errors == [not_found_error]
        assert utils.get_agent_lookup_failure_counts(single_entity, failing_manager.lookup_errors) == (
            utils.SummaryCounts(1, 0, ["VENDOR_ERROR"])
        )

    def test_resolve_clears_earlier_lookup_errors(self) -> None:
        """Verifies that a second lookup on the same manager does not keep the errors of the first lookup."""
        manager = make_manager()
        host = MagicMock(_id="agent-2")
        manager.get_hosts = MagicMock(side_effect=[requests.ConnectionError("refused"), [host]])
        entities = [make_entity("host-1", "HOSTNAME")]

        assert manager.resolve_agent_id_from_entities(entities) is None
        assert [type(error) for error in manager.lookup_errors] == [requests.ConnectionError]
        assert manager.resolve_agent_id_from_entities(entities) == "agent-2"
        assert manager.lookup_errors == []

    @pytest.mark.parametrize(
        ("status_code", "body", "expected"),
        [
            (409, b"{}", ("VENDOR_ERROR", "FireEyeHXManagerError", 409)),
            (404, b'{"message": "Host not found"}', ("ENDPOINT_NOT_FOUND", "FireEyeHXNotFoundError", 404)),
            (403, b'{"message": "Forbidden"}', ("PERMISSION_DENIED", "FireEyeHXManagerError", 403)),
            (500, b"not json", ("VENDOR_ERROR", "FireEyeHXManagerError", 500)),
        ],
    )
    def test_validate_response_chains_http_error(
        self,
        status_code: int,
        body: bytes,
        expected: tuple[str, str, int],
    ) -> None:
        """Verifies that each manager error has the HTTP error as its cause and keeps its classification."""
        with pytest.raises(FireEyeHXManagerError) as raised:
            FireEyeHXManager.validate_response(make_response(status_code, body), "Request failed")

        assert isinstance(raised.value.__cause__, requests.HTTPError)
        assert utils.classify_exception(raised.value) == expected

    def test_get_token_missing_header_raises_auth_failed(self) -> None:
        """Verify get_token raises AUTHENTICATION_FAILED when X-FeApi-Token is missing."""
        manager = make_manager()
        manager.session.get = MagicMock(return_value=make_response(200))

        with pytest.raises(
            FireEyeHXManagerError,
            match=r"^Authentication failed\. No X-FeApi-Token found\.$",
        ) as raised:
            manager.get_token()

        assert raised.value.error_type == utils.ErrorType.AUTHENTICATION_FAILED
        assert utils.classify_exception(raised.value) == ("AUTHENTICATION_FAILED", "FireEyeHXManagerError", None)


class TestEndpointFailureRecording:
    """Tests for in-memory target-keyed endpoint failure tracking and summary field selection."""

    def test_records_classified_status(self) -> None:
        """Records target key, saved error type, exception class name, and HTTP status >= 400."""
        tracker = utils.EndpointFailureTracker()
        error = FireEyeHXManagerError("forbidden", status_code=403)

        tracker.record("entity-a", utils.ErrorType.VENDOR_ERROR, error)

        assert tracker.surviving(lambda _key: utils.ErrorType.VENDOR_ERROR) == [
            utils.EndpointFailure("entity-a", utils.ErrorType.VENDOR_ERROR, "FireEyeHXManagerError", 403)
        ]

    def test_drops_http_status_below_400(self) -> None:
        """Drops non-error HTTP status codes below 400."""
        tracker = utils.EndpointFailureTracker()
        tracker.record("entity-a", utils.ErrorType.UNKNOWN_ERROR, FireEyeHXManagerError("ok", status_code=200))
        tracker.record(
            "entity-b",
            utils.ErrorType.UNKNOWN_ERROR,
            FireEyeHXManagerError("redirect", status_code=302),
        )

        assert tracker.surviving(lambda _key: utils.ErrorType.UNKNOWN_ERROR) == [
            utils.EndpointFailure("entity-a", utils.ErrorType.UNKNOWN_ERROR, "FireEyeHXManagerError", None),
            utils.EndpointFailure("entity-b", utils.ErrorType.UNKNOWN_ERROR, "FireEyeHXManagerError", None),
        ]

    def test_tracker_never_raises(self) -> None:
        """Suppresses errors from classification, internal storage, discard, and surviving lookup."""
        tracker = utils.EndpointFailureTracker()
        with patch.object(utils, "classify_exception", side_effect=RuntimeError("classifier failed")):
            tracker.record("entity-a", utils.ErrorType.VENDOR_ERROR, ValueError("x"))
        assert tracker.surviving(lambda _key: utils.ErrorType.VENDOR_ERROR) == []

        class BrokenDict(dict[object, utils.EndpointFailure]):
            def pop(self, *args: object, **kwargs: object) -> utils.EndpointFailure:
                raise RuntimeError("pop failed")

            def values(self):
                raise RuntimeError("values failed")

        broken_tracker = utils.EndpointFailureTracker()
        broken_tracker._records = BrokenDict()
        broken_tracker.record("entity-a", utils.ErrorType.VENDOR_ERROR, ValueError("x"))
        broken_tracker.discard("entity-a")
        assert broken_tracker.surviving(lambda _key: utils.ErrorType.VENDOR_ERROR) == []

        tracker.record("entity-a", utils.ErrorType.VENDOR_ERROR, FireEyeHXManagerError("err", status_code=500))

        def broken_lookup(_key: object) -> str | None:
            raise RuntimeError("lookup failed")

        assert tracker.surviving(broken_lookup) == []

    def test_same_key_recovery_and_replacement_order(self) -> None:
        """Drops recovered keys, updates replaced keys to write order, and keeps first surviving peer."""
        # 500 -> success on entity-a, peer entity-b 502 => 502
        recovered = utils.EndpointFailureTracker()
        results_recovered: dict[str, dict[str, str | None]] = {}
        recovered.record("entity-a", utils.ErrorType.VENDOR_ERROR, FireEyeHXManagerError("e1", status_code=500))
        results_recovered["entity-a"] = {"result": "failure", "error_type": utils.ErrorType.VENDOR_ERROR}
        recovered.discard("entity-a")
        results_recovered["entity-a"] = {"result": "success", "error_type": None}
        recovered.record("entity-b", utils.ErrorType.VENDOR_ERROR, FireEyeHXManagerError("e2", status_code=502))
        results_recovered["entity-b"] = {"result": "failure", "error_type": utils.ErrorType.VENDOR_ERROR}
        assert [f.http_status for f in recovered.surviving(utils.build_operation_result_lookup(results_recovered))] == [
            502
        ]

        # 500 -> 502 on entity-a => 502
        replaced = utils.EndpointFailureTracker()
        replaced.record("entity-a", utils.ErrorType.VENDOR_ERROR, FireEyeHXManagerError("e1", status_code=500))
        replaced.record("entity-a", utils.ErrorType.VENDOR_ERROR, FireEyeHXManagerError("e2", status_code=502))
        assert [f.http_status for f in replaced.surviving(lambda _key: utils.ErrorType.VENDOR_ERROR)] == [502]

        # entity-a 500 -> entity-b 502 -> entity-a 503 => write order is entity-b (502), then entity-a (503)
        reordered = utils.EndpointFailureTracker()
        reordered.record("entity-a", utils.ErrorType.VENDOR_ERROR, FireEyeHXManagerError("e1", status_code=500))
        reordered.record("entity-b", utils.ErrorType.VENDOR_ERROR, FireEyeHXManagerError("e2", status_code=502))
        reordered.record("entity-a", utils.ErrorType.VENDOR_ERROR, FireEyeHXManagerError("e3", status_code=503))
        assert [(f.key, f.http_status) for f in reordered.surviving(lambda _key: utils.ErrorType.VENDOR_ERROR)] == [
            ("entity-b", 502),
            ("entity-a", 503),
        ]

    def test_surviving_filters_stale_record_even_without_discard(self) -> None:
        """Drops records whose final saved error type no longer matches, even if discard was skipped."""
        tracker = utils.EndpointFailureTracker()
        tracker.record("entity-a", utils.ErrorType.VENDOR_ERROR, FireEyeHXManagerError("e1", status_code=500))
        tracker.record("entity-b", utils.ErrorType.VENDOR_ERROR, FireEyeHXManagerError("e2", status_code=502))
        final_results: dict[str, dict[str, str | None]] = {
            "entity-a": {"result": "failure", "error_type": utils.ErrorType.ENDPOINT_NOT_FOUND},
            "entity-b": {"result": "failure", "error_type": utils.ErrorType.VENDOR_ERROR},
        }
        assert [(f.key, f.http_status) for f in tracker.surviving(utils.build_operation_result_lookup(final_results))] == [
            ("entity-b", 502)
        ]

    def test_first_match_keeps_order_for_same_type(self) -> None:
        """Selects the first recorded failure matching error_type even if status differs or is missing."""
        status_then_none = [
            utils.EndpointFailure("entity-a", utils.ErrorType.VENDOR_ERROR, "FireEyeHXManagerError", 502),
            utils.EndpointFailure("entity-b", utils.ErrorType.VENDOR_ERROR, "FireEyeHXNotFoundError", None),
        ]
        none_then_status = [
            utils.EndpointFailure("entity-a", utils.ErrorType.VENDOR_ERROR, "FireEyeHXNotFoundError", None),
            utils.EndpointFailure("entity-b", utils.ErrorType.VENDOR_ERROR, "FireEyeHXManagerError", 502),
        ]
        two_statuses = [
            utils.EndpointFailure("entity-a", utils.ErrorType.VENDOR_ERROR, "FireEyeHXManagerError", 500),
            utils.EndpointFailure("entity-b", utils.ErrorType.VENDOR_ERROR, "FireEyeHXManagerError", 503),
        ]
        counts = utils.SummaryCounts(2, 0, [utils.ErrorType.VENDOR_ERROR, utils.ErrorType.VENDOR_ERROR])

        line_status_first = utils.build_action_result_summary(
            EXECUTION_STATE_FAILED,
            counts,
            utils.SummaryRunContext(endpoint_failures=status_then_none),
        )
        line_none_first = utils.build_action_result_summary(
            EXECUTION_STATE_FAILED,
            counts,
            utils.SummaryRunContext(endpoint_failures=none_then_status),
        )
        line_two_statuses = utils.build_action_result_summary(
            EXECUTION_STATE_FAILED,
            counts,
            utils.SummaryRunContext(endpoint_failures=two_statuses),
        )

        assert "exc_type=FireEyeHXManagerError http_status=502" in line_status_first
        assert "exc_type=FireEyeHXNotFoundError http_status=NONE" in line_none_first
        assert "exc_type=FireEyeHXManagerError http_status=500" in line_two_statuses

    def test_older_higher_priority_reason_without_match_stays_none(self) -> None:
        """Leaves exc_type and http_status as NONE when the dominant reason has no matching record."""
        failures = [utils.EndpointFailure("entity-a", utils.ErrorType.CONNECTION_ERROR, "ConnectionError", None)]
        counts = utils.SummaryCounts(2, 0, [utils.ErrorType.AUTHENTICATION_FAILED, utils.ErrorType.CONNECTION_ERROR])

        line = utils.build_action_result_summary(
            EXECUTION_STATE_FAILED,
            counts,
            utils.SummaryRunContext(endpoint_failures=failures),
        )

        assert "error_type=AUTHENTICATION_FAILED" in line
        assert "exc_type=NONE http_status=NONE" in line

    def test_run_error_wins_over_endpoint_failures(self) -> None:
        """Uses the run-ending exception for exc_type and http_status even when endpoint reason dominates."""
        failures = [
            utils.EndpointFailure("entity-a", utils.ErrorType.AUTHENTICATION_FAILED, "FireEyeHXManagerError", 401)
        ]
        counts = utils.SummaryCounts(2, 0, [utils.ErrorType.AUTHENTICATION_FAILED])
        run_error = requests.ConnectionError("refused")

        line = utils.build_action_result_summary(
            EXECUTION_STATE_FAILED,
            counts,
            utils.SummaryRunContext(error=run_error, endpoint_failures=failures),
        )

        assert "error_type=AUTHENTICATION_FAILED" in line
        assert "exc_type=ConnectionError http_status=NONE" in line

    def test_in_progress_timeout_marker_ignores_endpoint_failures(self) -> None:
        """Never populates exc_type or http_status on an IN_PROGRESS timeout-marker line."""
        failures = [utils.EndpointFailure("entity-a", utils.ErrorType.TIMEOUT, "Timeout", None)]
        line = utils.build_action_result_summary(
            EXECUTION_STATE_INPROGRESS,
            utils.SummaryCounts(1, 0, [utils.ErrorType.TIMEOUT]),
            utils.SummaryRunContext(error_type=utils.ErrorType.TIMEOUT, endpoint_failures=failures),
        )

        assert "execution_state=IN_PROGRESS" in line
        assert "exc_type=NONE http_status=NONE" in line

    def test_lookup_failure_counts_records_only_when_supported_entity_present(self) -> None:
        """Records lookup errors only when at least one HOSTNAME or ADDRESS entity is present."""
        err = requests.ConnectionError("refused")
        unsupported_tracker = utils.EndpointFailureTracker()
        utils.get_agent_lookup_failure_counts(
            [make_entity("u", "USERUNIQNAME")],
            [err],
            endpoint_failures=unsupported_tracker,
        )
        assert unsupported_tracker.surviving(lambda _key: utils.ErrorType.CONNECTION_ERROR) == []

        supported_tracker = utils.EndpointFailureTracker()
        utils.get_agent_lookup_failure_counts(
            [make_entity("h", "HOSTNAME")],
            [err],
            endpoint_failures=supported_tracker,
        )
        assert supported_tracker.surviving(lambda _key: utils.ErrorType.CONNECTION_ERROR) == [
            utils.EndpointFailure(("agent_lookup", 0), utils.ErrorType.CONNECTION_ERROR, "ConnectionError", None)
        ]

    def test_target_entity_id_counts_handles_tuples_strings_missing_and_errors(self) -> None:
        """Handles tuple entries, legacy string entries, missing attribute, and access errors."""

        class Stub:
            pass

        missing = Stub()
        assert utils._get_target_entity_id_counts(missing) == (0, 0)

        tuples = Stub()
        tuples.target_entity_ids = [("h1", "HOSTNAME"), ("ip1", "ADDRESS"), ("u1", "USERUNIQNAME")]
        assert utils._get_target_entity_id_counts(tuples) == (2, 1)

        legacy = Stub()
        legacy.target_entity_ids = ["legacy-1", "legacy-2"]
        assert utils._get_target_entity_id_counts(legacy) == (2, 0)

        class BrokenStub:
            @property
            def target_entity_ids(self) -> list[tuple[str, str]]:
                raise RuntimeError("boom")

        assert utils._get_target_entity_id_counts(BrokenStub()) == (0, 0)

    def test_log_target_setup_error_summary_agent_id_skips_target_entities(self) -> None:
        """Uses targets=1 skipped=0 and avoids reading target_entities when Agent Id is set."""

        class GuardedAction:
            LOGGER = MagicMock()

            @property
            def target_entities(self) -> list[MagicMock]:
                raise AssertionError("target_entities should not be read when Agent Id is set")

        guarded = GuardedAction()
        utils.log_target_setup_error_summary(
            guarded,
            ValueError("bad input"),
            utils.ErrorType.INVALID_INPUT,
            agent_id_param="agent-1",
        )
        [line] = [call.args[0] for call in guarded.LOGGER.info.call_args_list]
        assert line == (
            "ACTION_RESULT_SUMMARY v=1 outcome=FAILURE error_type=INVALID_INPUT "
            "execution_state=FAILED targets=1 failed=1 skipped=0 exc_type=ValueError http_status=NONE"
        )

    def test_log_target_setup_error_summary_never_raises(self) -> None:
        """Suppresses logger failures inside log_target_setup_error_summary."""
        siemplify = MagicMock(target_entities=[make_entity("h", "HOSTNAME")])
        siemplify.LOGGER.info.side_effect = RuntimeError("info down")
        siemplify.LOGGER.warn.side_effect = RuntimeError("warn down")

        utils.log_target_setup_error_summary(siemplify, ValueError("bad"), utils.ErrorType.CONFIGURATION_ERROR)
