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

import importlib
import io
import json
import pathlib
import time
from typing import TYPE_CHECKING, Any

import pytest
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import submit_sample
from ..common import CONFIG_PATH
from . import support
from .support import record_siemplify_calls, reset_vmray_config

if TYPE_CHECKING:
    import types

    from integration_testing.platform.script_output import MockActionOutput

    from ..core.product import VMRay
    from ..core.session import VMRaySession

SUBMISSION_ID = 7
SAMPLE_ID = 42
SAMPLE_NAME = "sample.bin"
WEBIF_URL = "https://vmray.example.com/user/submission/view?id=7"
SAMPLE_SHA256 = "a" * 64
FILE_CONTENT = b"dummy sample content"

SUBMIT_OK: dict[str, Any] = {
    "errors": [],
    "submissions": [{"submission_id": SUBMISSION_ID}],
    "samples": [{"sample_id": SAMPLE_ID}],
}
SUBMISSION_FINISHED: dict[str, Any] = {
    "submission_finished": True,
    "submission_verdict": "malicious",
    "submission_severity": "malicious",
    "submission_score": 100,
    "submission_webif_url": WEBIF_URL,
    "submission_sample_sha256": SAMPLE_SHA256,
}
SUBMISSION_RUNNING: dict[str, Any] = {"submission_finished": False}
SAMPLE: dict[str, Any] = {"sample_type": "Windows Exe", "sample_created": "2026-01-01T00:00:00"}
ATTACHMENTS: list[dict[str, Any]] = [
    {"evidenceId": 1, "evidenceName": "report", "fileType": ".docx"},
    {"evidenceId": 2, "evidenceName": "payload", "fileType": "exe"},
    {"evidenceId": 3, "type": 1, "evidenceName": "a comment"},
]
ATTACHMENT_BYTES: dict[int, bytes] = {1: b"docx bytes", 2: b"exe bytes", 3: b"comment"}


def _pending_blob(
    source: str = "sample.bin", started_at: float | None = None, analysis_timeout: int | None = None
) -> str:
    """Serialise the additional_data state a previous run would have produced."""
    submission = {"source": source, "submission_id": SUBMISSION_ID, "sample_id": SAMPLE_ID, "is_finished": False}
    blob: dict[str, Any] = {"is_finished": False, "submissions": [submission]}
    if started_at is not None:
        blob.update({"started_at": started_at, "analysis_timeout": analysis_timeout})
    return json.dumps(blob)


@pytest.fixture(autouse=True)
def isolated_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep class-level VMRayConfig changes and real sleeps out of the tests."""
    reset_vmray_config(monkeypatch)
    config = submit_sample.VMRayConfig
    for name in ("SUBMISSION_COMMENT", "SUBMISSION_TAGS", "ANALYSIS_TIMEOUT", "ANALYZER_MODE"):
        monkeypatch.setattr(config, name, getattr(config, name))
    monkeypatch.setattr("time.sleep", lambda *_args, **_kwargs: None)


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> types.SimpleNamespace:
    """Record the SDK calls that would reach the SOAR platform."""
    return record_siemplify_calls(monkeypatch)


@pytest.fixture
def sample_file(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    """Create a dummy sample file in tmp_path and make it the working directory (File Path is relative)."""
    path = tmp_path / SAMPLE_NAME
    path.write_bytes(FILE_CONTENT)
    monkeypatch.chdir(tmp_path)
    return path


@pytest.fixture
def case_attachments(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Serve ATTACHMENTS as the case wall and record which attachment ids get downloaded."""
    downloaded: list[int] = []

    def get_attachment(_self: Any, attachment_id: int) -> io.BytesIO:
        downloaded.append(attachment_id)
        return io.BytesIO(ATTACHMENT_BYTES[attachment_id])

    for module_prefix in ("soar_sdk.", ""):
        action_cls = importlib.import_module(f"{module_prefix}SiemplifyAction").SiemplifyAction
        monkeypatch.setattr(action_cls, "get_attachments", lambda _self, _case_id: ATTACHMENTS)
        monkeypatch.setattr(action_cls, "get_attachment", get_attachment)
    return downloaded


def _register_submit(vmray: VMRay, body: dict[str, Any] | None = SUBMIT_OK) -> None:
    """Register the healthcheck and the sample upload endpoint."""
    vmray.add_ok("GET", "/rest/system_info", {})
    vmray.add_ok("POST", "/rest/sample/submit", body)


def _register_finished(vmray: VMRay) -> None:
    """Register the endpoints hit while a finished submission is polled and summarised."""
    vmray.add_ok("GET", "/rest/system_info", {})
    vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_FINISHED)
    vmray.add_ok("GET", f"/rest/sample/{SAMPLE_ID}", SAMPLE)


def _posts(session: VMRaySession) -> list[Any]:
    """Return the recorded POST requests to the submit endpoint."""
    return [r.request for r in session.request_history if r.request.url.path == "/rest/sample/submit"]


def _json_result(action_output: MockActionOutput) -> Any:
    """Return the parsed JSON result of the action."""
    raw = action_output.results.json_output.json_result
    return json.loads(raw) if isinstance(raw, str) else raw


class TestSubmitSampleFilePath:
    """First run with the File Path parameter."""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={
            "File Path": SAMPLE_NAME,
            "Submission Comment": "my comment",
            "Tags": "a, b",
            "Analysis Timeout": "30",
            "Analyzer Mode": "static_dynamic",
            "Archive Password": "infected",
        },
    )
    def test_uploads_with_options_and_stays_in_progress(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        sample_file: pathlib.Path,
        calls: types.SimpleNamespace,
    ) -> None:
        """The file is uploaded with all options; a still-running submission keeps the action IN_PROGRESS."""
        _register_submit(vmray)
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_first_run(submit_sample.main)

        post = _posts(script_session)[0]
        assert post.kwargs["data"]["comment"] == "my comment"
        assert post.kwargs["data"]["tags"] == "a,b"
        assert post.kwargs["data"]["user_config"] == '{"timeout":30}'
        assert post.kwargs["data"]["analyzer_mode"] == "static_dynamic"
        assert post.kwargs["data"]["archive_password"] == "infected"
        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS
        assert action_output.results.output_message == "0/1 submission(s) finished."
        state = json.loads(action_output.results.result_value)
        assert state["is_finished"] is False
        assert state["submissions"][0]["source"] == SAMPLE_NAME
        assert state["submissions"][0]["submission_id"] == SUBMISSION_ID
        assert calls.create_case_insight.calls == []
        assert sample_file.exists()

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": SAMPLE_NAME},
    )
    def test_finished_immediately_completes_with_insight(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        sample_file: pathlib.Path,
        calls: types.SimpleNamespace,
    ) -> None:
        """A submission that is already finished on the first poll completes and creates one insight."""
        _register_submit(vmray)
        _register_finished(vmray)

        support.run_as_first_run(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == "1/1 submission(s) finished (1 malicious, 0 failed)."
        submission = _json_result(action_output)["submissions"][0]
        assert submission["verdict"] == "malicious"
        assert submission["score"] == 100
        assert submission["webif_url"] == WEBIF_URL
        assert len(calls.create_case_insight.calls) == 1
        assert calls.create_case_insight.calls[0][1]["title"] == f"VMRay Sample Submission - {SAMPLE_NAME}"

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": SAMPLE_NAME, "Create Insight": "false"},
    )
    def test_create_insight_false_skips_insight(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        sample_file: pathlib.Path,
        calls: types.SimpleNamespace,
    ) -> None:
        """Create Insight = false completes without a case insight."""
        _register_submit(vmray)
        _register_finished(vmray)

        support.run_as_first_run(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert calls.create_case_insight.calls == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": SAMPLE_NAME},
    )
    def test_submission_http_error_fails_with_reason_and_failure_insight(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        sample_file: pathlib.Path,
        calls: types.SimpleNamespace,
    ) -> None:
        """A rejected upload fails the action, names the file and records a failure insight."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("POST", "/rest/sample/submit", status_code=500, message="boom")

        support.run_as_first_run(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        message = action_output.results.output_message
        assert message.startswith("File submission failed for all 1 file(s). Failed: sample.bin (")
        assert "boom" in message
        assert len(calls.create_case_insight.calls) == 1
        assert calls.create_case_insight.calls[0][1]["severity"] == 2

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": SAMPLE_NAME},
    )
    def test_errors_list_in_ok_response_fails_with_reason(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        sample_file: pathlib.Path,
    ) -> None:
        """A 200 answer with a non-empty errors list is a failed submission carrying VMRay's reason."""
        _register_submit(vmray, {"errors": [{"error_msg": "Incorrect archive password"}]})

        support.run_as_first_run(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Incorrect archive password" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": "missing.bin"},
    )
    def test_missing_file_fails_without_upload(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        tmp_path: pathlib.Path,
        monkeypatch: pytest.MonkeyPatch,
        calls: types.SimpleNamespace,
    ) -> None:
        """A File Path that does not exist fails that file and never POSTs to VMRay."""
        monkeypatch.chdir(tmp_path)
        _register_submit(vmray)

        support.run_as_first_run(submit_sample.main)

        assert _posts(script_session) == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith(
            "File submission failed for all 1 file(s). Failed: missing.bin ("
        )

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": SAMPLE_NAME, "Analysis Timeout": "  ", "Analyzer Mode": " ", "Tags": " , "},
    )
    def test_blank_optional_params_keep_defaults(
        self,
        script_session: VMRaySession,
        vmray: VMRay,
        sample_file: pathlib.Path,
    ) -> None:
        """Blank timeout/mode/tags are ignored and the configured defaults are sent."""
        _register_submit(vmray)
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_first_run(submit_sample.main)

        data = _posts(script_session)[0].kwargs["data"]
        assert data["user_config"] == '{"timeout":%d}' % submit_sample.VMRayConfig.ANALYSIS_TIMEOUT
        assert data["analyzer_mode"] == submit_sample.VMRayConfig.ANALYZER_MODE
        assert data["tags"] == ",".join(submit_sample.VMRayConfig.SUBMISSION_TAGS)

    @pytest.mark.parametrize("timeout", ["abc", "-5", "0", "1.5"])
    def test_invalid_analysis_timeout_fails_without_upload(
        self,
        timeout: str,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        sample_file: pathlib.Path,
    ) -> None:
        """A non-integer or < 1 timeout is rejected up front, like Submit URL does."""

        @set_metadata(
            integration_config_file_path=CONFIG_PATH,
            parameters={"File Path": SAMPLE_NAME, "Analysis Timeout": timeout},
        )
        def run() -> None:
            support.run_as_first_run(submit_sample.main)

        run()

        assert _posts(script_session) == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "Analysis Timeout" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": SAMPLE_NAME, "Analyzer Mode": "turbo"},
    )
    def test_unknown_analyzer_mode_fails_without_upload(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        sample_file: pathlib.Path,
    ) -> None:
        """An unsupported Analyzer Mode is rejected with the list of supported values."""
        support.run_as_first_run(submit_sample.main)

        assert _posts(script_session) == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.output_message.startswith("Invalid value for 'Analyzer Mode'")
        assert "reputation_static_dynamic" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": SAMPLE_NAME, "Analysis Timeout": "300", "Analyzer Mode": "static"},
    )
    def test_valid_timeout_and_mode_are_sent_and_stored_for_polling(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        sample_file: pathlib.Path,
    ) -> None:
        """A valid timeout/mode is sent to VMRay and the timeout and start time go into the state blob."""
        _register_submit(vmray)
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_first_run(submit_sample.main)

        data = _posts(script_session)[0].kwargs["data"]
        assert data["user_config"] == '{"timeout":300}'
        assert data["analyzer_mode"] == "static"
        blob = json.loads(action_output.results.result_value)
        assert blob["analysis_timeout"] == 300
        assert isinstance(blob["started_at"], float)

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": SAMPLE_NAME},
    )
    def test_healthcheck_failure_fails_the_action(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        sample_file: pathlib.Path,
    ) -> None:
        """A rejected healthcheck fails the action before any upload."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        support.run_as_first_run(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith(
            'Error executing action "VMRay - Submit Sample". Reason:'
        )
        assert "Invalid API key" in action_output.results.output_message


class TestSubmitSampleKeepsAnalystFile:
    """A File Path belongs to the analyst: the action must never delete it or its folder."""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": f"samples/{SAMPLE_NAME}"},
    )
    def test_file_and_folder_survive_a_successful_submission(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        tmp_path: pathlib.Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The file is uploaded and both the file and its (otherwise empty) folder are still there."""
        sample_dir = tmp_path / "samples"
        sample_dir.mkdir()
        sample = sample_dir / SAMPLE_NAME
        sample.write_bytes(FILE_CONTENT)
        monkeypatch.chdir(tmp_path)
        _register_submit(vmray)
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_first_run(submit_sample.main)

        assert len(_posts(script_session)) == 1
        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS
        assert sample.read_bytes() == FILE_CONTENT
        assert sample_dir.is_dir()

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Path": f"samples/{SAMPLE_NAME}"},
    )
    def test_file_and_folder_survive_a_failed_submission(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        tmp_path: pathlib.Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A rejected upload fails the action but still leaves the analyst's file and folder alone."""
        sample_dir = tmp_path / "samples"
        sample_dir.mkdir()
        sample = sample_dir / SAMPLE_NAME
        sample.write_bytes(FILE_CONTENT)
        monkeypatch.chdir(tmp_path)
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("POST", "/rest/sample/submit", status_code=500, message="boom")

        support.run_as_first_run(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert sample.read_bytes() == FILE_CONTENT
        assert sample_dir.is_dir()


class TestSubmitSampleCaseAttachments:
    """First run without File Path: files come from the case attachments."""

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_all_file_attachments_are_uploaded_and_non_files_skipped(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        case_attachments: list[int],
    ) -> None:
        """Every file attachment (type 4 / untyped) is downloaded and submitted; wall comments are ignored."""
        _register_submit(vmray)
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_first_run(submit_sample.main)

        assert case_attachments == [1, 2]
        assert len(_posts(script_session)) == 2
        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS
        sources = [item["source"] for item in json.loads(action_output.results.result_value)["submissions"]]
        assert sources == ["report.docx", "payload.exe"]

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_downloaded_temp_files_and_directory_are_removed(
        self,
        vmray: VMRay,
        case_attachments: list[int],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Files the action downloads are temporary: both the files and their directory are gone afterwards."""
        temp_dirs: list[pathlib.Path] = []
        real_mkdtemp = submit_sample.tempfile.mkdtemp

        def recording_mkdtemp(*args: Any, **kwargs: Any) -> str:
            """Create the real temp directory and remember where it is."""
            path = real_mkdtemp(*args, **kwargs)
            temp_dirs.append(pathlib.Path(path))
            return path

        monkeypatch.setattr(submit_sample.tempfile, "mkdtemp", recording_mkdtemp)
        _register_submit(vmray)
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_first_run(submit_sample.main)

        assert case_attachments == [1, 2]
        assert len(temp_dirs) == 1
        assert not temp_dirs[0].exists()

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_attachment_names_cannot_escape_the_temp_directory_or_collide(
        self,
        vmray: VMRay,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Untrusted attachment names are reduced to a file name and made unique by the attachment id."""
        hostile = [
            {"evidenceId": 7, "evidenceName": "../../escape", "fileType": ".bin"},
            {"evidenceId": 8, "evidenceName": "/abs/escape", "fileType": ".bin"},
            {"evidenceId": 9, "evidenceName": "same", "fileType": ".bin"},
            {"evidenceId": 10, "evidenceName": "same", "fileType": ".bin"},
            {"evidenceId": "../../evil", "evidenceName": "..", "fileType": ""},
        ]
        paths: list[pathlib.Path] = []

        def get_attachment(_self: Any, _attachment_id: int) -> io.BytesIO:
            return io.BytesIO(b"x")

        for module_prefix in ("soar_sdk.", ""):
            action_cls = importlib.import_module(f"{module_prefix}SiemplifyAction").SiemplifyAction
            monkeypatch.setattr(action_cls, "get_attachments", lambda _self, _case_id: hostile)
            monkeypatch.setattr(action_cls, "get_attachment", get_attachment)

        def record(_self: Any, sample_file: Any) -> dict[str, Any]:
            paths.append(pathlib.Path(sample_file.path))
            return {}

        monkeypatch.setattr(submit_sample.SubmitSample, "_submit_one", record)
        vmray.add_ok("GET", "/rest/system_info", {})

        support.run_as_first_run(submit_sample.main)

        assert len(paths) == 5
        assert len({path.parent for path in paths}) == 5  # one directory per attachment
        assert len({path.parent.parent for path in paths}) == 1  # inside a single temp root
        assert [path.name for path in paths] == [
            "escape.bin",
            "escape.bin",
            "same.bin",
            "same.bin",
            "attachment_4",
        ]  # original names kept; a name that is only ".." falls back to a safe one
        # Folders are numbered by position, never taken from the untrusted attachment id.
        assert [path.parent.name for path in paths] == ["0", "1", "2", "3", "4"]

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_temp_directory_is_removed_when_writing_an_attachment_fails(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A local write failure part-way through leaves neither the temp directory nor earlier downloads behind."""
        attachments = [
            {"evidenceId": 1, "evidenceName": "first", "fileType": ".bin"},
            {"evidenceId": 2, "evidenceName": "second", "fileType": ".bin"},
        ]
        temp_dirs: list[pathlib.Path] = []
        real_mkdtemp = submit_sample.tempfile.mkdtemp
        real_write_bytes = pathlib.Path.write_bytes

        def recording_mkdtemp(*args: Any, **kwargs: Any) -> str:
            path = real_mkdtemp(*args, **kwargs)
            temp_dirs.append(pathlib.Path(path))
            return path

        def failing_write_bytes(self: pathlib.Path, data: bytes) -> int:
            if self.name == "second.bin":
                raise OSError("disk full")
            return real_write_bytes(self, data)

        for module_prefix in ("soar_sdk.", ""):
            action_cls = importlib.import_module(f"{module_prefix}SiemplifyAction").SiemplifyAction
            monkeypatch.setattr(action_cls, "get_attachments", lambda _self, _case_id: attachments)
            monkeypatch.setattr(action_cls, "get_attachment", lambda _self, _attachment_id: io.BytesIO(b"x"))
        monkeypatch.setattr(submit_sample.tempfile, "mkdtemp", recording_mkdtemp)
        monkeypatch.setattr(pathlib.Path, "write_bytes", failing_write_bytes)
        vmray.add_ok("GET", "/rest/system_info", {})

        support.run_as_first_run(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert len(temp_dirs) == 1
        assert not temp_dirs[0].exists()  # the first attachment's file went with it

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Names": " .EXE "},
    )
    def test_file_names_filter_selects_matching_attachments(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        case_attachments: list[int],
    ) -> None:
        """File Names is trimmed, lowercased and matched as a substring of the attachment file name."""
        _register_submit(vmray)
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_first_run(submit_sample.main)

        assert case_attachments == [2]
        assert len(_posts(script_session)) == 1
        sources = [item["source"] for item in json.loads(action_output.results.result_value)["submissions"]]
        assert sources == ["payload.exe"]

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"File Names": "nothing-matches"},
    )
    def test_filter_without_match_fails_with_no_attachments_message(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
        case_attachments: list[int],
    ) -> None:
        """When no attachment matches the filter nothing is uploaded and the action fails."""
        vmray.add_ok("GET", "/rest/system_info", {})

        support.run_as_first_run(submit_sample.main)

        assert case_attachments == []
        assert _posts(script_session) == []
        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith("No matching attachments found on case ")

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_case_without_attachments_fails(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A case whose attachment listing is empty has nothing to submit."""
        for module_prefix in ("soar_sdk.", ""):
            action_cls = importlib.import_module(f"{module_prefix}SiemplifyAction").SiemplifyAction
            monkeypatch.setattr(action_cls, "get_attachments", lambda _self, _case_id: [])
        vmray.add_ok("GET", "/rest/system_info", {})

        support.run_as_first_run(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert action_output.results.output_message.startswith("No matching attachments found on case ")

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_attachment_download_failure_skips_that_attachment(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An attachment that cannot be downloaded is skipped; the others are still submitted."""

        def get_attachment(_self: Any, attachment_id: int) -> io.BytesIO:
            if attachment_id == 1:
                raise RuntimeError("download failed")
            return io.BytesIO(ATTACHMENT_BYTES[attachment_id])

        for module_prefix in ("soar_sdk.", ""):
            action_cls = importlib.import_module(f"{module_prefix}SiemplifyAction").SiemplifyAction
            monkeypatch.setattr(action_cls, "get_attachments", lambda _self, _case_id: ATTACHMENTS)
            monkeypatch.setattr(action_cls, "get_attachment", get_attachment)
        _register_submit(vmray)
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_first_run(submit_sample.main)

        sources = [item["source"] for item in json.loads(action_output.results.result_value)["submissions"]]
        assert sources == ["payload.exe"]


class TestSubmitSampleContinuation:
    """Continuation runs driven by the hidden additional_data parameter."""

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _pending_blob()},
    )
    def test_still_running_stays_in_progress(
        self,
        script_session: VMRaySession,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A submission that is not finished keeps the action IN_PROGRESS and returns the state."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_continuation(submit_sample.main)

        paths = [item.request.url.path for item in script_session.request_history]
        assert paths == ["/rest/system_info", f"/rest/submission/{SUBMISSION_ID}"]
        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS
        assert action_output.results.output_message == "0/1 submission(s) finished."
        assert json.loads(action_output.results.result_value)["is_finished"] is False

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _pending_blob()},
    )
    def test_finished_completes_with_parsed_json_and_insight(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        calls: types.SimpleNamespace,
    ) -> None:
        """A finished submission completes, exposes the verdict in the JSON result and creates an insight."""
        _register_finished(vmray)

        support.run_as_continuation(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == "1/1 submission(s) finished (1 malicious, 0 failed)."
        result = _json_result(action_output)
        assert result["is_finished"] is True
        assert result["submissions"][0]["verdict"] == "malicious"
        assert result["submissions"][0]["severity"] == "malicious"
        assert result["submissions"][0]["sample_sha256"] == SAMPLE_SHA256
        assert len(calls.create_case_insight.calls) == 1

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _pending_blob()},
    )
    def test_status_check_error_marks_submission_failed(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        calls: types.SimpleNamespace,
    ) -> None:
        """An HTTP error while polling fails that submission; with none finished the action completes with false."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_error("GET", f"/rest/submission/{SUBMISSION_ID}", status_code=500, message="oops")

        support.run_as_continuation(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == (
            "0/1 submission(s) finished (0 malicious, 1 failed). "
            f"Failed: sample.bin (Status check failed for submission {SUBMISSION_ID}.)"
        )
        assert len(calls.create_case_insight.calls) == 1
        assert calls.create_case_insight.calls[0][1]["severity"] == 2

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _pending_blob(), "Create Insight": "false"},
    )
    def test_create_insight_false_skips_insight(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        calls: types.SimpleNamespace,
    ) -> None:
        """Create Insight = false completes without a case insight."""
        _register_finished(vmray)

        support.run_as_continuation(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert calls.create_case_insight.calls == []

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _pending_blob()},
    )
    def test_insight_failure_adds_warning_but_still_completes(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
        calls: types.SimpleNamespace,
    ) -> None:
        """A failing create_case_insight only appends a WARNING to the message."""
        calls.create_case_insight.side_effect = RuntimeError("insight boom")
        _register_finished(vmray)

        support.run_as_continuation(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert action_output.results.output_message == (
            "1/1 submission(s) finished (1 malicious, 0 failed). "
            "WARNING: Failed to create the case insight for sample.bin (error: insight boom)."
        )

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _pending_blob(started_at=time.time() - 10_000, analysis_timeout=120)},
    )
    def test_submission_past_the_deadline_is_reported_timed_out(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A submission still running after timeout + buffer is failed with a 'timed out' reason."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)
        vmray.add_ok("GET", f"/rest/sample/{SAMPLE_ID}", SAMPLE)

        support.run_as_continuation(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert "0/1 submission(s) finished (0 malicious, 1 failed)" in action_output.results.output_message
        assert "sample.bin (timed out)" in action_output.results.output_message

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _pending_blob(started_at=time.time(), analysis_timeout=120)},
    )
    def test_submission_within_the_deadline_keeps_polling(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """Before the deadline a running submission stays IN_PROGRESS."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_continuation(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _pending_blob()},
    )
    def test_legacy_blob_without_start_time_has_no_deadline(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """State written by an older run (no started_at) keeps polling instead of failing."""
        vmray.add_ok("GET", "/rest/system_info", {})
        vmray.add_ok("GET", f"/rest/submission/{SUBMISSION_ID}", SUBMISSION_RUNNING)

        support.run_as_continuation(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.IN_PROGRESS

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"additional_data": _pending_blob()},
    )
    def test_continuation_healthcheck_failure_fails_the_action(
        self,
        action_output: MockActionOutput,
        vmray: VMRay,
    ) -> None:
        """A rejected healthcheck on a continuation run fails the action."""
        vmray.add_error("GET", "/rest/system_info", status_code=401, message="Invalid API key")

        support.run_as_continuation(submit_sample.main)

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Invalid API key" in action_output.results.output_message
