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

"""Remote resolution, run-config, timeout, and display hardening of `mp execute`."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

import pytest
import typer

from mp.dev_env.errors import ApiRequestError, GuardrailBlockedError, IntegrationNotFoundError, ParameterValidationError
from mp.dev_env.models import InstalledIntegrationInfo, LiveActionSnapshot, parse_result_json, wait_for_live_action
from mp.execute import display, guardrails, resolution
from mp.execute.run_config import (
    DEFAULT_ASYNC_LIVE_TIMEOUT_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    RunConfig,
    load_run_config,
    resolve_timeout,
)

if TYPE_CHECKING:
    from pathlib import Path


def test_match_remote_integration_falls_back_to_staging_only_custom_integrations() -> None:
    installed: list[InstalledIntegrationInfo] = [
        InstalledIntegrationInfo("VirusTotal", "VirusTotal"),
        InstalledIntegrationInfo("VirusTotal__g1", "VirusTotal", is_staging=True, production_identifier="VirusTotal"),
        InstalledIntegrationInfo("MyNewInt__g2", "My New Int", is_staging=True, production_identifier="MyNewInt"),
        InstalledIntegrationInfo("Orphan__g3", "Orphan Tool", is_staging=True),
    ]

    assert resolution.match_remote_integration("VirusTotal", installed) == "VirusTotal"
    for query in ("MyNewInt", "my_new_int", "My New Int"):
        assert resolution.match_remote_integration(query, installed) == "MyNewInt"
    assert resolution.match_remote_integration("orphan tool", installed) == "Orphan"
    assert resolution.match_remote_integration("Orphan", installed) == "Orphan"
    with pytest.raises(IntegrationNotFoundError, match="Integration 'Censys' is not installed on the platform"):
        resolution.match_remote_integration("Censys", installed, alias_lookup=None)

    duplicated: list[InstalledIntegrationInfo] = [
        InstalledIntegrationInfo("Tool__g1", "Tool", is_staging=True, production_identifier="Tool"),
        InstalledIntegrationInfo("TOOL__g2", "Tool", is_staging=True, production_identifier="TOOL"),
    ]
    with pytest.raises(IntegrationNotFoundError, match="more than one integration"):
        resolution.match_remote_integration("Tool", duplicated)


def test_run_config_strict_ints_and_null_parameters(tmp_path: Path) -> None:
    null_params: Path = tmp_path / "null.yaml"
    null_params.write_text("case_id: 5\ntimeout: 900\nparameters:\n", encoding="utf-8")
    assert load_run_config(null_params) == RunConfig(case_id=5, timeout=900, parameters={})

    for name, text in {
        "bool_case.yaml": "case_id: true\n",
        "bool_timeout.yaml": "timeout: true\n",
        "str_case.yaml": "case_id: '5'\n",
        "float_timeout.yaml": "timeout: 1.5\n",
    }.items():
        path: Path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        with pytest.raises(ParameterValidationError, match="Invalid run-config"):
            load_run_config(path)


def test_resolve_timeout_defaults_async_live_case_runs_to_ten_minutes() -> None:
    assert resolve_timeout(None, live_case=False, is_async=False) == DEFAULT_TIMEOUT_SECONDS == 180
    assert resolve_timeout(None, live_case=False, is_async=True) == DEFAULT_TIMEOUT_SECONDS
    assert resolve_timeout(None, live_case=True, is_async=False) == DEFAULT_TIMEOUT_SECONDS
    assert resolve_timeout(None, live_case=True, is_async=True) == DEFAULT_ASYNC_LIVE_TIMEOUT_SECONDS == 600
    assert resolve_timeout(45, live_case=True, is_async=True) == 45
    assert resolve_timeout(1200, live_case=False, is_async=False) == 1200


def test_gateway_deadline_warning_only_for_long_ide_runs_on_bounded_backends(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING, logger=guardrails.logger.name)

    for live_case in (False, True):
        for is_async in (False, True):
            guardrails.warn_if_gateway_deadline_exceeded(
                300, live_case=live_case, gateway_deadline=300, is_async=is_async
            )
            guardrails.warn_if_gateway_deadline_exceeded(
                1200, live_case=live_case, gateway_deadline=None, is_async=is_async
            )
    guardrails.warn_if_gateway_deadline_exceeded(1200, live_case=True, gateway_deadline=300, is_async=True)
    assert caplog.records == []

    messages: dict[tuple[bool, bool], str] = {}
    for live_case, is_async in ((False, False), (False, True), (True, False)):
        caplog.clear()
        guardrails.warn_if_gateway_deadline_exceeded(900, live_case=live_case, gateway_deadline=300, is_async=is_async)
        (record,) = caplog.records
        messages[live_case, is_async] = record.getMessage()

    ide_sync: str = messages[False, False]
    assert "~300s synchronous HTTP deadline" in ide_sync
    assert "only extends past ~5 minutes for async actions" in ide_sync
    assert "--production --live-case --timeout 900" not in ide_sync

    ide_async: str = messages[False, True]
    assert "~300s synchronous HTTP deadline" in ide_async
    assert "--production --live-case --timeout 900" in ide_async

    live_sync: str = messages[True, False]
    assert "~300s Google Cloud HTTP gateway deadline" in live_sync
    assert "only async actions return early for polling" in live_sync
    assert "check the case wall" in live_sync


def test_display_hides_missing_result_value_and_aligns_case_environments(capsys: pytest.CaptureFixture[str]) -> None:
    base: dict[str, Any] = {
        "status": "success",
        "command": display.COMMAND_ACTION,
        "action": "Ping",
        "integration": "VirusTotal",
        "environment": "staging",
        "engine": "ide",
        "case_id": 104,
        "result_name": "is_success",
        "result_value": None,
        "output": "ok",
        "error": None,
    }
    display.render_human(base)
    assert "Result is_success" not in capsys.readouterr().out

    display.render_human({**base, "result_value": "false"})
    assert "Result is_success: false" in capsys.readouterr().out

    cases: list[dict[str, Any]] = [
        {"case_id": 1, "case_type": "TEST", "status": "OPENED", "environment": "Default Environment", "title": "A"},
        {"case_id": 22, "case_type": "TEST", "status": "OPENED", "environment": "Lab", "title": "B"},
    ]
    display.render_human({"status": "success", "command": display.COMMAND_LIST_CASES, "cases": cases, "error": None})
    lines: list[str] = capsys.readouterr().out.splitlines()
    title_columns: list[int] = [line.rindex(title) for line, title in zip(lines, ("TITLE", "A", "B"), strict=True)]
    assert len(set(title_columns)) == 1
    assert lines[1].index("Default Environment") == lines[2].index("Lab") == lines[0].index("ENVIRONMENT")


def test_display_disables_rich_emoji_and_emits_strict_json_on_non_finite_floats(
    capsys: pytest.CaptureFixture[str],
) -> None:
    doc: dict[str, Any] = {
        "status": "error",
        "command": display.COMMAND_ACTION,
        "action": "Ping",
        "integration": "VirusTotal",
        "environment": "staging",
        "engine": "ide",
        "case_id": 104,
        "result_name": "is_success",
        "result_value": "ok:x:done",
        "output": "host:cd:dvd a:b:c",
        "debug_output": "trace:x:end",
        "error": {"code": "ACTION_FAILED", "message": "failed:x:here"},
    }
    display.render_human(doc)
    captured = capsys.readouterr()
    assert "ok:x:done" in captured.out
    assert "host:cd:dvd a:b:c" in captured.out
    assert "trace:x:end" in captured.out
    assert "failed:x:here" in captured.err

    # parse_result_json rejects non-finite constants into raw fallback.
    parsed, raw = parse_result_json('{"v": NaN}')
    assert parsed is None
    assert raw == '{"v": NaN}'

    # run_with_output_boundary sanitizes already-decoded non-finite floats so stdout is strict RFC 8259 JSON.
    exit_code: int = display.run_with_output_boundary(
        display.COMMAND_ACTION,
        json_mode=True,
        fn=lambda: ({"status": "success", "command": display.COMMAND_ACTION, "result_json": {"v": float("nan")}}, 0),
    )
    assert exit_code == 0
    stdout: str = capsys.readouterr().out
    assert "NaN" not in stdout
    loaded: dict[str, Any] = json.loads(stdout)
    assert loaded["result_json"] == {"v": "nan"}


def test_empty_alert_id_missing_poll_id_and_tty_confirmation_edge_cases(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(typer.BadParameter, match="--alert-id must not be empty"):
        guardrails.validate_flag_combinations(production=True, live_case=True, alert_id="   ", timeout=180)

    # Pending manual action without a result_id fails fast instead of polling empty resultIdStr.
    with pytest.raises(ApiRequestError, match="without a result ID"):
        wait_for_live_action(
            LiveActionSnapshot(status="ASYNC_PENDING", result_id=""),
            lambda _rid, _timeout: LiveActionSnapshot(status="COMPLETED"),
            timeout_seconds=60,
            poll_interval_seconds=1,
        )

    # Accepted TTY prompt succeeds without raising; typer.Abort maps to ABORTED with exit 3.
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("typer.confirm", lambda *_args, **_kwargs: True)
    guardrails.require_confirmation("Run on Production?", yes=False, json_mode=False)

    def _raise_abort(*_args: object, **_kwargs: object) -> bool:
        raise typer.Abort

    monkeypatch.setattr("typer.confirm", _raise_abort)
    abort_rc: int = display.run_with_output_boundary(
        display.COMMAND_PING,
        json_mode=True,
        fn=lambda: (
            guardrails.require_confirmation("Run on Production?", yes=False, json_mode=False) or {},
            0,
        ),
    )
    assert abort_rc == 3
    abort_doc: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert abort_doc["status"] == "blocked"
    assert abort_doc["error"]["code"] == "ABORTED"

    # Non-TTY without -y raises GuardrailBlockedError even when allow_real_case came from YAML.
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    with pytest.raises(GuardrailBlockedError, match="re-run with -y/--yes"):
        guardrails.require_confirmation("Run against EXTERNAL case?", yes=False, json_mode=False)
