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

"""Poll-deadline error codes and Rich-safe logging of platform text in `mp execute`."""

from __future__ import annotations

import dataclasses
import logging
from http import HTTPStatus
from typing import TYPE_CHECKING, Any

import mp.core.logger.setup
from mp.core.logger.setup import setup_logging
from mp.dev_env import models
from mp.dev_env.errors import ApiRequestError
from mp.dev_env.models import ActionExecutionResult, LiveActionSnapshot, live_action_result
from mp.execute import display
from mp.execute.flow import action as action_flow
from mp.execute.run_config import EffectiveActionOptions

from .fake_client import FakeDevEnvClient, make_case

if TYPE_CHECKING:
    from collections.abc import Callable

    import pytest

    from mp.dev_env.models import HttpTimeout


def _document(result: ActionExecutionResult) -> dict[str, Any]:
    return display.action_document(
        result,
        production=True,
        engine="live_case",
        integration="VirusTotal",
        target_integration_id="VirusTotal",
        action="Detonate",
        instance_id="i-1",
        case=make_case(500),
        alert_ids=["grp-a"],
    )


def test_poll_deadline_expiry_reports_api_timeout_and_other_failures_report_action_failed() -> None:
    timed_out: ActionExecutionResult = live_action_result(
        LiveActionSnapshot(status="ASYNC_PENDING"), timed_out=True, timeout_seconds=600
    )
    faulted: ActionExecutionResult = live_action_result(
        LiveActionSnapshot(status="FAULTED"), timed_out=False, timeout_seconds=600
    )

    timeout_error: dict[str, str] = _document(timed_out)["error"]
    assert timeout_error["code"] == "API_TIMEOUT"
    assert timeout_error["message"].startswith("Action still ASYNC_PENDING after 600s polling timeout;")
    assert "check the case wall in the SecOps UI before re-running" in timeout_error["message"]
    assert _document(faulted)["error"] == {"code": "ACTION_FAILED", "message": "Action finished with status FAULTED."}
    assert faulted.error_code is None


def test_platform_text_with_rich_markup_is_logged_verbatim_without_killing_the_log_thread(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    restore_logging_and_config: None,
) -> None:
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.delenv("CLICOLOR_FORCE", raising=False)
    stoppers: list[Callable[[], None]] = []
    monkeypatch.setattr(mp.core.logger.setup.atexit, "register", stoppers.append)
    monkeypatch.setattr(models.time, "sleep", lambda _seconds: None)
    setup_logging(stderr=True)
    assert len(stoppers) == 1

    client: FakeDevEnvClient = FakeDevEnvClient(cases=[dataclasses.replace(make_case(7), title="Case [/weird] [prod]")])
    options: EffectiveActionOptions = EffectiveActionOptions(
        case_id=None,
        alert_id=None,
        instance=None,
        timeout=None,
        production=False,
        live_case=False,
        allow_real_case=False,
        parameters={},
    )
    polls: list[LiveActionSnapshot | ApiRequestError] = [
        ApiRequestError(
            "Get manual action result failed with HTTP 503: [/reset] [bold]busy",
            status_code=HTTPStatus.SERVICE_UNAVAILABLE,
        ),
        LiveActionSnapshot(status="COMPLETED", result_id="r1"),
    ]

    def _fetch(_result_id: str, _timeout: HttpTimeout) -> LiveActionSnapshot:
        outcome: LiveActionSnapshot | ApiRequestError = polls.pop(0)
        if isinstance(outcome, ApiRequestError):
            raise outcome
        return outcome

    try:
        case = action_flow._resolve_case(client, options)  # ruff:ignore[private-member-access]
        snapshot, timed_out = models.wait_for_live_action(
            LiveActionSnapshot(status="ASYNC_PENDING", result_id="r1"),
            _fetch,
            timeout_seconds=60,
            poll_interval_seconds=1.0,
        )
        logging.getLogger(action_flow.__name__).info("after the platform text")
    finally:
        stoppers[0]()

    err: str = capsys.readouterr().err
    assert (case.case_id, snapshot.status, timed_out) == (7, "COMPLETED", False)
    assert "MarkupError" not in err
    assert "Using the newest open test case 7 (Case [/weird] [prod])." in err
    assert "HTTP 503: [/reset] [bold]busy" in err
    assert "after the platform text" in err
