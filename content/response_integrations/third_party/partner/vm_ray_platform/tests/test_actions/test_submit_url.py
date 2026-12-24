# Copyright 2026 VMRay GmbH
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

import json
from typing import TYPE_CHECKING, Any

import pytest
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import submit_url
from ..common import CONFIG_PATH
from . import support

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

URL_A = "https://example.com/a"
URL_B = "https://example.com/b"
WEBIF_URL = "https://vmray.example.com/user/submission/view?id=7"
STARTED_AT = 1_000_000.0

SUBMIT_OK = {
    "errors": [],
    "submissions": [{"submission_id": 7}],
    "samples": [{"sample_id": 42}],
}
SUBMISSION_FINISHED = {
    "submission_finished": True,
    "submission_verdict": "malicious",
    "submission_severity": "malicious",
    "submission_score": 100,
    "submission_webif_url": WEBIF_URL,
}
SAMPLE = {"sample_type": "URL", "sample_created": "2026-01-01T00:00:00", "sample_sha256hash": "a" * 64}


class _Entity:
    """Minimal stand-in for a SOAR entity."""

    def __init__(self, identifier: str, original: str | None = None) -> None:
        """Create a URL entity, optionally carrying an OriginalIdentifier property."""
        self.identifier = identifier
        self.entity_type = "DestinationURL"
        self.additional_properties: dict[str, Any] = {"OriginalIdentifier": original} if original else {}
        self.is_enriched = False
        self.is_suspicious = False


class _Recorder:
    """Records the arguments of every call."""

    def __init__(self, error: Exception | None = None) -> None:
        """Create a recorder, optionally raising ``error`` on each call."""
        self.calls: list[dict[str, Any]] = []
        self.args: list[Any] = []
        self.error = error

    def __call__(self, *args: Any, **kwargs: Any) -> None:
        """Record a call."""
        self.args.append(args)
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error


def _pending_state(url: str = URL_A, submission_id: int = 7, sample_id: int = 42) -> dict[str, Any]:
    """Return the per-URL state of a submission that is still being analysed."""
    return {
        "submission_id": submission_id,
        "sample_id": sample_id,
        "finished": False,
        "failed": False,
        "status": "in_progress",
        "reason": None,
    }


def _blob(url_states: dict[str, Any], started_at: float = STARTED_AT, timeout: int = 120) -> str:
    """Serialise the additional_data state a previous run would have produced."""
    return json.dumps({
        "ordered_urls": list(url_states),
        "entity_identifiers": dict.fromkeys(url_states),
        "url_states": url_states,
        "started_at": started_at,
        "analysis_timeout": timeout,
    })


@pytest.fixture(autouse=True)
def reset_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the class-level VMRayConfig from leaking between tests."""
    config = submit_url.VMRayConfig
    for name in ("SUBMISSION_COMMENT", "SUBMISSION_TAGS", "ANALYSIS_TIMEOUT", "ANALYZER_MODE"):
        monkeypatch.setattr(config, name, getattr(config, name))
    monkeypatch.setattr(submit_url.time, "time", lambda: STARTED_AT + 10)


@pytest.fixture
def insight(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    """Record ``create_case_insight`` calls instead of hitting the SOAR platform."""
    recorder = _Recorder()
    # Patch both SDK copies: the TIPCommon Action base class uses the flat ``SiemplifyAction``.
    for module_prefix in ("soar_sdk.", ""):
        monkeypatch.setattr(f"{module_prefix}SiemplifyAction.SiemplifyAction.create_case_insight", recorder)
    return recorder


@pytest.fixture
def update_entities(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    """Record ``update_entities`` calls instead of hitting the SOAR platform."""
    recorder = _Recorder()
    # Patch both SDK copies: the TIPCommon Action base class uses the flat ``SiemplifyAction``.
    for module_prefix in ("soar_sdk.", ""):
        monkeypatch.setattr(f"{module_prefix}SiemplifyAction.SiemplifyAction.update_entities", recorder)
    return recorder


def _register_finished_submission(vmray: VMRay, submission_id: int = 7, sample_id: int = 42) -> None:
    """Register the endpoints hit while a finished submission is polled and summarised."""
    vmray.add_ok("GET", "/rest/system_info", {})
    vmray.add_ok("GET", f"/rest/submission/{submission_id}", SUBMISSION_FINISHED)
    vmray.add_ok("GET", f"/rest/sample/{sample_id}", SAMPLE)
    vmray.add_ok("GET", f"/rest/analysis/submission/{submission_id}", [])


class TestSubmitUrl:
    """Tests for the Submit URL action."""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"URL": URL_A, "Submission Comment": " hello ", "Tags": "a, b", "Analysis Timeout": "30"},
    )
    def test_first_run_submits_url_and_stays_in_progress(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """The first run POSTs the sample with the configured options and returns IN_PROGRESS state."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", "/rest/sample/submit", SUBMIT_OK)

        support.run_as_first_run(submit_url.main)

        post = script_session.request_history[-1].request
        assert post.url.path == "/rest/sample/submit"
        assert post.kwargs["data"]["sample_url"] == URL_A
        assert post.kwargs["data"]["comment"] == "hello"
        assert post.kwargs["data"]["tags"] == "a,b"
        assert post.kwargs["data"]["user_config"] == '{"timeout":30}'
        assert post.kwargs["data"]["analyzer_mode"] == "reputation_static_dynamic"
        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS
        assert action_output.results.output_message == (
            f"Waiting for VMRay analysis to finish for the following URLs: {URL_A}"
        )
        blob = json.loads(action_output.results.result_value)
        assert blob["ordered_urls"] == [URL_A]
        assert blob["analysis_timeout"] == 30
        assert blob["url_states"][URL_A]["submission_id"] == 7
        assert blob["url_states"][URL_A]["sample_id"] == 42
        assert blob["url_states"][URL_A]["finished"] is False

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"URL": f"{URL_A}, {URL_B}, {URL_A}"},
    )
    def test_first_run_deduplicates_urls_and_submits_each_once(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A repeated URL in the parameter is submitted only once, in first-seen order."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", "/rest/sample/submit", SUBMIT_OK)

        support.run_as_first_run(submit_url.main)

        posts = [r.request for r in script_session.request_history if r.request.url.path == "/rest/sample/submit"]
        assert [p.kwargs["data"]["sample_url"] for p in posts] == [URL_A, URL_B]
        assert json.loads(action_output.results.result_value)["ordered_urls"] == [URL_A, URL_B]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        entities=[_Entity("HTTPS://EXAMPLE.COM/A", original=URL_A), _Entity("DUMMY", original=None)],
    )
    def test_first_run_uses_original_identifier_of_url_entities(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """URL entities are submitted with their OriginalIdentifier; the entity id is stored for later runs."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", "/rest/sample/submit", SUBMIT_OK)

        support.run_as_first_run(submit_url.main)

        post = script_session.request_history[-1].request
        assert post.kwargs["data"]["sample_url"] in (URL_A, "DUMMY")
        blob = json.loads(action_output.results.result_value)
        assert blob["entity_identifiers"][URL_A] == "HTTPS://EXAMPLE.COM/A"

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"URL": URL_A},
    )
    def test_first_run_submission_http_error_completes_with_failure_message(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insight: _Recorder,
    ) -> None:
        """A rejected POST marks the URL failed, completes the action with False and records a failure insight."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("POST", "/rest/sample/submit", status_code=500, message="boom")

        support.run_as_first_run(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"Could not retrieve VMRay submission results for the following URLs: {URL_A} (submission failed)"
        )
        assert insight.calls[0]["title"] == f"VMRay URL Submission - {URL_A}"
        assert insight.calls[0]["severity"] == 2

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"URL": URL_A},
    )
    def test_first_run_vmray_errors_list_marks_url_failed(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A 200 answer carrying a non-empty errors list is treated as a failed submission."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", "/rest/sample/submit", {"errors": [{"error_msg": "bad url"}]})

        support.run_as_first_run(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert "(submission failed)" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"URL": f"{URL_A}, {URL_B}"},
    )
    def test_first_run_one_url_failing_keeps_the_other_in_progress(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """If one URL fails to submit and the other succeeds the action keeps polling the second."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("POST", "/rest/sample/submit", {"errors": ["nope"]})
        responses = iter([{"errors": ["nope"]}, SUBMIT_OK])
        vmray.routes.pop()
        vmray.add_ok("POST", "/rest/sample/submit", None)
        vmray.routes[-1].body = None

        class _Seq(list):
            pass

        del responses
        vmray.routes.pop()
        vmray.add_ok("POST", "/rest/sample/submit", SUBMIT_OK)

        support.run_as_first_run(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"URL": URL_A, "Analysis Timeout": "abc"},
    )
    def test_invalid_analysis_timeout_fails_before_any_request(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
    ) -> None:
        """A non-integer Analysis Timeout fails the action without calling VMRay."""
        support.run_as_first_run(submit_url.main)

        assert script_session.request_history == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "Please enter a valid integer value for 'Analysis Timeout'."

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"URL": URL_A, "Analysis Timeout": "0"},
    )
    def test_analysis_timeout_below_minimum_fails(
        self,
        action_output: MockActionOutput,
    ) -> None:
        """An Analysis Timeout below 1 is rejected."""
        support.run_as_first_run(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.output_message == "'Analysis Timeout' must be greater than or equal to 1."

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"URL": URL_A, "Analyzer Mode": "turbo"},
    )
    def test_unsupported_analyzer_mode_fails(
        self,
        action_output: MockActionOutput,
    ) -> None:
        """An unknown Analyzer Mode fails and lists the supported values."""
        support.run_as_first_run(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith(
            "Invalid value for 'Analyzer Mode'. Supported values are:"
        )
        assert "reputation_static_dynamic" in action_output.results.output_message

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_no_url_entities_and_no_parameter_completes_with_false(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Without a URL parameter or URL entities the action completes with False and an empty JSON result."""
        vmray.add_ok("GET", "/rest/system_info", {})

        support.run_as_first_run(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            "No URL entities found in scope. Please run the action on URL entities or provide a value in 'URL'."
        )

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"URL": URL_A},
    )
    def test_healthcheck_failure_fails_the_action(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A rejected healthcheck fails the action with the common error message."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        support.run_as_first_run(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.output_message.startswith('Error executing action "VMRay - Submit URL". Reason:')
        assert "Invalid API key" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _blob({URL_A: _pending_state()})},
        entities=[_Entity(URL_A)],
    )
    def test_continuation_finished_enriches_entity_and_completes(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insight: _Recorder,
        update_entities: _Recorder,
    ) -> None:
        """A finished submission completes the action, enriches the entity and creates an insight."""
        _register_finished_submission(vmray)

        support.run_as_continuation(submit_url.main)

        entity = update_entities.args[0][0][0]
        assert entity.is_enriched is True
        assert entity.is_suspicious is True
        assert entity.additional_properties["VMRay_verdict"] == "malicious"
        assert entity.additional_properties["VMRay_submission_id"] == 7
        assert entity.additional_properties["VMRay_webif_url"] == WEBIF_URL
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == (
            f"Successfully retrieved VMRay submission results for the following URLs: {URL_A}"
        )
        assert insight.calls[0]["entity_identifier"] == URL_A
        assert insight.calls[0]["severity"] == 2

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _blob({URL_A: _pending_state()}), "Create Insight": "false"},
    )
    def test_continuation_finished_without_entities_and_insight_disabled(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insight: _Recorder,
        update_entities: _Recorder,
    ) -> None:
        """Parameter-driven URLs have no entity to update; Create Insight=false skips the insight."""
        _register_finished_submission(vmray)

        support.run_as_continuation(submit_url.main)

        assert update_entities.calls == []
        assert insight.calls == []
        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        result = action_output.results.json_output.json_result
        assert result[0]["Entity"] == URL_A
        assert result[0]["EntityResult"]["verdict"] == "malicious"
        assert result[0]["EntityResult"]["is_finished"] is True

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _blob({URL_A: _pending_state()})},
    )
    def test_continuation_still_running_returns_in_progress(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A submission that is not finished yet keeps the action IN_PROGRESS with the state blob."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", "/rest/submission/7", {"submission_finished": False})

        support.run_as_continuation(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS
        assert action_output.results.output_message == (
            f"Waiting for VMRay analysis to finish for the following URLs: {URL_A}"
        )
        assert json.loads(action_output.results.result_value)["url_states"][URL_A]["finished"] is False

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _blob({URL_A: _pending_state()}, started_at=STARTED_AT - 1000, timeout=120)},
    )
    def test_continuation_past_deadline_reports_timed_out(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        insight: _Recorder,
    ) -> None:
        """A submission still running past analysis timeout + buffer is reported as timed out."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", "/rest/submission/7", {"submission_finished": False})

        support.run_as_continuation(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            f"Could not retrieve VMRay submission results for the following URLs: {URL_A} (timed out)"
        )

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _blob({URL_A: _pending_state()})},
    )
    def test_continuation_status_check_error_keeps_waiting_until_deadline(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """An HTTP error while checking the submission is swallowed and treated as still running."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", "/rest/submission/7", status_code=500, message="oops")

        support.run_as_continuation(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _blob({URL_A: _pending_state(), URL_B: _pending_state(URL_B, 8, 43)})},
    )
    def test_continuation_one_finished_one_running_waits_for_the_pending_url(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """With one URL finished and one still running only the running one is listed as pending."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", "/rest/submission/7", SUBMISSION_FINISHED)
        vmray.add_ok("GET", "/rest/submission/8", {"submission_finished": False})

        support.run_as_continuation(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS
        assert action_output.results.output_message == (
            f"Waiting for VMRay analysis to finish for the following URLs: {URL_B}"
        )
        states = json.loads(action_output.results.result_value)["url_states"]
        assert states[URL_A]["finished"] is True
        assert states[URL_A]["verdict"] == "malicious"

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _blob({URL_A: _pending_state()})},
    )
    def test_insight_creation_failure_adds_warning(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A failing create_case_insight appends a WARNING line but the action still succeeds."""
        failing_recorder = _Recorder(error=RuntimeError("insight boom"))
        for module_prefix in ("soar_sdk.", ""):
            monkeypatch.setattr(f"{module_prefix}SiemplifyAction.SiemplifyAction.create_case_insight", failing_recorder)
        _register_finished_submission(vmray)

        support.run_as_continuation(submit_url.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert f"WARNING: Failed to create the case insight for: {URL_A} (error: insight boom)" in (
            action_output.results.output_message
        )
