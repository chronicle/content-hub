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

"""End-to-end tests for `mp execute suite` (YAML loading, assertions, parallelism, guardrails, artifacts)."""

from __future__ import annotations

import json
import sys
import threading
import time
from typing import TYPE_CHECKING, Any

from typer.testing import CliRunner

from mp.dev_env.models import (
    ActionExecutionResult,
    ActionPayload,
    CaseAlertInfo,
    IdeActionTestRequest,
    RemoteActionParamDef,
)
from mp.execute import display
from mp.execute.flow import common as execute_common
from mp.execute.typer_app import execute_app

from .fake_client import PROD_ID, FakeDevEnvClient, make_case

if TYPE_CHECKING:
    from pathlib import Path

    import pytest
    from typer.testing import Result


def _build_client() -> FakeDevEnvClient:
    raw_json: str = json.dumps([{"Address": "8.8.8.8", "IPType": "IPV4"}])
    return FakeDevEnvClient(
        cases=[
            make_case(
                104,
                case_type="TEST",
                create_time="10",
                alerts=(CaseAlertInfo(alert_group_identifier="grp-1", status="OPEN", identifier="a1"),),
            ),
            make_case(205, case_type="EXTERNAL", create_time="20"),
        ],
        deployed_actions={
            "Detect IP": ActionPayload(
                display_name="Detect IP",
                script="print('ok')",
                parameters=(
                    RemoteActionParamDef(name="IP", param_type="STRING", mandatory=True),
                    RemoteActionParamDef(name="API Key", param_type="PASSWORD", mandatory=False, default_value=""),
                ),
            ),
            "Math Op": ActionPayload(
                display_name="Math Op",
                script="print('42')",
                parameters=(
                    RemoteActionParamDef(
                        name="Mode",
                        param_type="DDL",
                        mandatory=True,
                        default_value="Add",
                        optional_values=("Add", "Multiply"),
                    ),
                ),
            ),
        },
        ide_result=ActionExecutionResult(
            status="success",
            output="Detected 1 IP (result=42)",
            debug_output="INFO finished cleanly",
            result_name="is_success",
            result_json={"JsonResult": {"Title": "JsonResult", "RawJson": raw_json}},
        ),
    )


def _invoke(monkeypatch: pytest.MonkeyPatch, client: FakeDevEnvClient, *args: str) -> Result:
    monkeypatch.setattr(execute_common, "connect_client", lambda: client)
    monkeypatch.setattr(sys, "argv", ["mp", "execute", *args])
    return CliRunner().invoke(execute_app, list(args))


def test_suite_runs_mixed_ping_action_and_negative_cases_with_artifacts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client: FakeDevEnvClient = _build_client()
    suite_file: Path = tmp_path / "suite.yaml"
    suite_file.write_text(
        f"""
name: Core smoke suite
defaults:
  integration: {PROD_ID}
  case_id: 104
tests:
  - name: Connectivity check
    kind: ping
    assert:
      output_contains: Connection established
  - name: ../../Detect IPv4 with JSONPath
    action: Detect IP
    parameters:
      IP: 8.8.8.8
    assert:
      output_regex: "result=\\\\d+"
      debug_output_contains: finished cleanly
      json_result:
        - path: "$[0].IPType"
          equals: IPV4
        - path: "$.JsonResult.RawJson[0].Address"
          equals: 8.8.8.8
  - name: Missing mandatory parameter
    action: Detect IP
    assert:
      error_code: INVALID_PARAMETER
""",
        encoding="utf-8",
    )
    out_dir: Path = tmp_path / "artifacts"

    res: Result = _invoke(monkeypatch, client, "suite", str(suite_file), "--output-dir", str(out_dir), "--json")
    assert res.exit_code == 0, res.output
    doc: dict[str, Any] = json.loads(res.stdout)
    assert set(doc) == set(display.SUITE_RESULT_KEYS)
    assert doc["status"] == "success"
    assert doc["total"] == 3
    assert doc["passed"] == 3
    assert doc["failed"] == 0
    assert doc["skipped"] == 0
    assert [t["name"] for t in doc["tests"]] == [
        "Connectivity check",
        "../../Detect IPv4 with JSONPath",
        "Missing mandatory parameter",
    ]
    assert (out_dir / "suite_results.json").is_file()
    saved_summary: dict[str, Any] = json.loads((out_dir / "suite_results.json").read_text(encoding="utf-8"))
    assert saved_summary["duration_ms"] is not None
    case_dirs: list[Path] = sorted((out_dir / "cases").iterdir())
    assert [d.name for d in case_dirs] == [
        "001_Connectivity_check",
        "002_Detect_IPv4_with_JSONPath",
        "003_Missing_mandatory_parameter",
    ]
    assert (case_dirs[1] / "result.json").is_file()
    assert (case_dirs[1] / "debug.log").read_text(encoding="utf-8") == "INFO finished cleanly"
    assert not (case_dirs[0] / "debug.log").exists()


def test_suite_discovers_directory_and_single_test_files_with_filter_and_fail_fast(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client: FakeDevEnvClient = _build_client()
    tests_dir: Path = tmp_path / "cases"
    nested: Path = tests_dir / "nested"
    nested.mkdir(parents=True)
    (tests_dir / "01_pass.yaml").write_text(
        f"name: First pass\nintegration: {PROD_ID}\naction: Math Op\n",
        encoding="utf-8",
    )
    (nested / "02_fail.yml").write_text(
        f"""
name: Second fail
integration: {PROD_ID}
action: Math Op
assert:
  output_contains: NOT_IN_OUTPUT
""",
        encoding="utf-8",
    )
    (nested / "03_after.yaml").write_text(
        f"name: Third skipped\nintegration: {PROD_ID}\naction: Math Op\n",
        encoding="utf-8",
    )

    res: Result = _invoke(monkeypatch, client, "suite", str(tests_dir), "--fail-fast", "--json")
    assert res.exit_code == 1
    doc: dict[str, Any] = json.loads(res.stdout)
    assert doc["status"] == "error"
    assert doc["error"]["code"] == "SUITE_FAILED"
    assert (doc["passed"], doc["failed"], doc["skipped"]) == (1, 1, 1)
    assert [t["status"] for t in doc["tests"]] == ["passed", "failed", "skipped"]

    # Human output shows failure details cleanly.
    human: Result = _invoke(monkeypatch, client, "suite", str(tests_dir), "--filter", "Second")
    assert human.exit_code == 1
    assert "Suite summary: 0 passed, 1 failed, 0 skipped" in human.output
    assert "[FAILED] #1 Second fail" in human.output
    assert "FAIL output_contains" in human.output

    # Zero filter matches exits 1 with INVALID_PARAMETER.
    no_match: Result = _invoke(monkeypatch, client, "suite", str(tests_dir), "--filter", "NoSuchTest", "--json")
    assert no_match.exit_code == 1
    assert json.loads(no_match.stdout)["error"]["code"] == "INVALID_PARAMETER"


def test_suite_parallel_workers_preserve_order_and_use_per_thread_clients(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    created_clients: list[FakeDevEnvClient] = []
    client_lock: threading.Lock = threading.Lock()

    class _DelayedFakeClient(FakeDevEnvClient):
        def execute_ide_action_test(self, request: IdeActionTestRequest) -> ActionExecutionResult:
            # Make test #1 slower than test #3 so completion order differs from declaration order.
            ip_val: str = request.action.parameter_values.get("IP", "")
            if ip_val == "1.1.1.1":
                time.sleep(0.08)
            elif ip_val == "2.2.2.2":
                time.sleep(0.04)
            return super().execute_ide_action_test(request)

    def _factory() -> FakeDevEnvClient:
        c: FakeDevEnvClient = _DelayedFakeClient(
            cases=_build_client().cases,
            deployed_actions=_build_client().deployed_actions,
            ide_result=_build_client().ide_result,
        )
        with client_lock:
            created_clients.append(c)
        return c

    suite_file: Path = tmp_path / "parallel.yaml"
    suite_file.write_text(
        f"""
defaults:
  integration: {PROD_ID}
tests:
  - name: Slow first
    action: Detect IP
    parameters: {{IP: 1.1.1.1}}
  - name: Medium second
    action: Detect IP
    parameters: {{IP: 2.2.2.2}}
  - name: Fast third
    action: Detect IP
    parameters: {{IP: 3.3.3.3}}
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(execute_common, "connect_client", _factory)
    monkeypatch.setattr(sys, "argv", ["mp", "execute", "suite", str(suite_file), "--workers", "3", "--json"])
    res: Result = CliRunner().invoke(execute_app, ["suite", str(suite_file), "--workers", "3", "--json"])

    assert res.exit_code == 0, res.output
    doc: dict[str, Any] = json.loads(res.stdout)
    assert doc["workers"] == 3
    assert [t["name"] for t in doc["tests"]] == ["Slow first", "Medium second", "Fast third"]
    assert [t["index"] for t in doc["tests"]] == [1, 2, 3]
    # 1 main client + at least 2 worker clients.
    assert len(created_clients) >= 2


def test_suite_guardrails_staging_override_and_secret_leak_detection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client: FakeDevEnvClient = _build_client()

    # 1. `yes` in YAML is rejected upfront.
    bad_yes: Path = tmp_path / "bad_yes.yaml"
    bad_yes.write_text(f"integration: {PROD_ID}\naction: Math Op\nyes: true\n", encoding="utf-8")
    yes_res: Result = _invoke(monkeypatch, client, "suite", str(bad_yes), "--json")
    assert yes_res.exit_code == 1
    assert json.loads(yes_res.stdout)["error"]["code"] == "INVALID_PARAMETER"

    # 2. Production suite blocked upfront (exit 3) before ANY test runs without -y under --json.
    prod_suite: Path = tmp_path / "prod.yaml"
    prod_suite.write_text(
        f"""
defaults:
  integration: {PROD_ID}
  production: true
  live_case: true
  alert_id: grp-1
tests:
  - name: Staging test first
    action: Math Op
    production: false
  - name: Prod live test second
    action: Math Op
""",
        encoding="utf-8",
    )
    blocked: Result = _invoke(monkeypatch, client, "suite", str(prod_suite), "--json")
    assert blocked.exit_code == 3
    assert json.loads(blocked.stdout)["error"]["code"] == "GUARDRAIL_BLOCKED"
    assert not client.called("execute_ide_action_test")
    assert not client.called("execute_live_case_action")

    # 3. `--staging` overrides production + live_case + alert_id cleanly without needing -y!
    staging_override: Result = _invoke(monkeypatch, client, "suite", str(prod_suite), "--staging", "--json")
    assert staging_override.exit_code == 0, staging_override.output
    staging_doc: dict[str, Any] = json.loads(staging_override.stdout)
    assert all(t["environment"] == "staging" for t in staging_doc["tests"])

    # 3b. With -y, the mixed staging + production live-case suite runs both engines cleanly.
    prod_ok: Result = _invoke(monkeypatch, client, "suite", str(prod_suite), "--yes", "--json")
    assert prod_ok.exit_code == 0, prod_ok.output
    prod_doc: dict[str, Any] = json.loads(prod_ok.stdout)
    assert [t["result"]["engine"] for t in prod_doc["tests"]] == ["ide", "live_case"]
    assert prod_doc["tests"][1]["result"]["alert_ids"] == ["grp-1"]

    # 4. Non-TEST case blocked upfront (exit 3) without --allow-real-case.
    real_case_suite: Path = tmp_path / "real_case.yaml"
    real_case_suite.write_text(
        f"integration: {PROD_ID}\naction: Math Op\ncase_id: 205\n",
        encoding="utf-8",
    )
    real_blocked: Result = _invoke(monkeypatch, client, "suite", str(real_case_suite), "--json")
    assert real_blocked.exit_code == 3
    assert json.loads(real_blocked.stdout)["error"]["code"] == "GUARDRAIL_BLOCKED"

    # With --allow-real-case -y it succeeds.
    real_ok: Result = _invoke(
        monkeypatch, client, "suite", str(real_case_suite), "--allow-real-case", "--yes", "--json"
    )
    assert real_ok.exit_code == 0, real_ok.output


def test_suite_password_param_secret_leak_fails_without_echoing_value(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    leak_val: str = "dummy-password-param-xyz"
    leak_client: FakeDevEnvClient = _build_client()
    leak_client.ide_result = ActionExecutionResult(
        status="success",
        output="ok",
        debug_output=f"debug echoed {leak_val}",
    )
    leak_suite: Path = tmp_path / "leak.yaml"
    leak_suite.write_text(
        f"""
integration: {PROD_ID}
action: Detect IP
parameters:
  IP: 8.8.8.8
  API Key: {leak_val}
""",
        encoding="utf-8",
    )
    leak_res: Result = _invoke(monkeypatch, leak_client, "suite", str(leak_suite), "--json")
    assert leak_res.exit_code == 1
    assert leak_val not in json.loads(leak_res.stdout)["tests"][0]["assertions"][-1]["message"]
    assert json.loads(leak_res.stdout)["tests"][0]["assertions"][-1]["name"] == "no_secret_leaks"


def test_suite_invalid_workers_and_keyboard_interrupt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client: FakeDevEnvClient = _build_client()
    single: Path = tmp_path / "one.yaml"
    single.write_text(f"integration: {PROD_ID}\naction: Math Op\n", encoding="utf-8")

    bad_w: Result = _invoke(monkeypatch, client, "suite", str(single), "--workers", "9")
    assert bad_w.exit_code == 2
    assert bad_w.stdout == ""

    client.execute_error = KeyboardInterrupt()
    interrupted: Result = _invoke(monkeypatch, client, "suite", str(single), "--json")
    assert interrupted.exit_code == 130
    assert json.loads(interrupted.stdout)["error"]["code"] == "INTERRUPTED"


def test_suite_parallel_fail_fast_cancels_pending_without_cancelled_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class _SlowFailClient(FakeDevEnvClient):
        def execute_ide_action_test(self, request: IdeActionTestRequest) -> ActionExecutionResult:
            if request.action.parameter_values.get("IP") != "fail-fast-now":
                time.sleep(0.08)
            return super().execute_ide_action_test(request)

    def _factory() -> FakeDevEnvClient:
        base: FakeDevEnvClient = _build_client()
        return _SlowFailClient(cases=base.cases, deployed_actions=base.deployed_actions, ide_result=base.ide_result)

    suite_file: Path = tmp_path / "pff.yaml"
    suite_file.write_text(
        f"""
defaults:
  integration: {PROD_ID}
tests:
  - name: Immediate fail
    action: Detect IP
    parameters: {{IP: fail-fast-now}}
    assert:
      output_contains: NEVER_MATCHES
  - name: Slow second
    action: Detect IP
    parameters: {{IP: 2.2.2.2}}
  - name: Queued third
    action: Detect IP
    parameters: {{IP: 3.3.3.3}}
  - name: Queued fourth
    action: Detect IP
    parameters: {{IP: 4.4.4.4}}
""",
        encoding="utf-8",
    )
    out_dir: Path = tmp_path / "pff_out"
    monkeypatch.setattr(execute_common, "connect_client", _factory)
    monkeypatch.setattr(
        sys, "argv", ["mp", "execute", "suite", str(suite_file), "-w", "2", "--fail-fast", "-o", str(out_dir), "--json"]
    )
    res: Result = CliRunner().invoke(
        execute_app, ["suite", str(suite_file), "-w", "2", "--fail-fast", "-o", str(out_dir), "--json"]
    )
    assert res.exit_code == 1
    doc: dict[str, Any] = json.loads(res.stdout)
    assert doc["error"]["code"] == "SUITE_FAILED"
    assert doc["failed"] == 1
    assert doc["skipped"] >= 1
    assert len(list((out_dir / "cases").iterdir())) == 4
