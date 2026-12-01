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

"""Result documents and markup-safe output for `mp execute`.

With `--json`, every success, error, and guardrail block writes exactly one JSON
document to stdout. In human mode, script output is printed with Rich markup and
emoji substitution disabled, so text such as `[Errno 2]` or `host:cd:dvd` is
shown verbatim.
"""

from __future__ import annotations

import json
import logging
import math
import sys
import time
from typing import TYPE_CHECKING, Any

import requests
import typer
from rich.console import Console

from mp.dev_env.errors import (
    API_TIMEOUT_CODE,
    GUARDRAIL_EXIT_CODE,
    NETWORK_ERROR_CODE,
    DevEnvError,
    GuardrailBlockedError,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from mp.dev_env.models import (
        ActionExecutionResult,
        ActionPayload,
        CaseSummary,
        DeployedActionSummary,
        IntegrationInstanceInfo,
        PingExecutionResult,
    )

logger: logging.Logger = logging.getLogger(__name__)

COMMAND_ACTION: str = "execute_action"
COMMAND_PING: str = "execute_ping"
COMMAND_LIST_CASES: str = "list_cases"
COMMAND_INSPECT: str = "execute_inspect"
COMMAND_SUITE: str = "execute_suite"
STATUS_SUCCESS: str = "success"
STATUS_ERROR: str = "error"
STATUS_BLOCKED: str = "blocked"
INTERRUPTED_EXIT_CODE: int = 130

ACTION_RESULT_KEYS: tuple[str, ...] = (
    "status",
    "command",
    "environment",
    "engine",
    "integration",
    "target_integration_id",
    "action",
    "instance_id",
    "case_id",
    "case_type",
    "alert_ids",
    "result_name",
    "result_value",
    "output",
    "result_json",
    "result_json_raw",
    "debug_output",
    "error",
    "duration_ms",
)
PING_RESULT_KEYS: tuple[str, ...] = (
    "status",
    "command",
    "environment",
    "integration",
    "target_integration_id",
    "instance_id",
    "instance_name",
    "successful",
    "message",
    "error",
    "duration_ms",
)
LIST_CASES_KEYS: tuple[str, ...] = ("status", "command", "include_real_cases", "cases", "error", "duration_ms")
INSPECT_RESULT_KEYS: tuple[str, ...] = (
    "status",
    "command",
    "environment",
    "integration",
    "target_integration_id",
    "instances",
    "actions",
    "action",
    "error",
    "duration_ms",
)
SUITE_RESULT_KEYS: tuple[str, ...] = (
    "status",
    "command",
    "total",
    "passed",
    "failed",
    "skipped",
    "workers",
    "output_dir",
    "tests",
    "error",
    "duration_ms",
)
ERROR_KEYS: tuple[str, ...] = ("status", "command", "error", "duration_ms")

ResultDocument = dict[str, Any]


def environment_name(*, production: bool) -> str:
    """Return the environment label used in result documents.

    Args:
        production: Whether the command targeted Production.

    Returns:
        `"production"` or `"staging"`.

    """
    return "production" if production else "staging"


def action_document(  # ruff:ignore[too-many-arguments]
    result: ActionExecutionResult,
    *,
    production: bool,
    engine: str,
    integration: str,
    target_integration_id: str,
    action: str,
    instance_id: str,
    case: CaseSummary,
    alert_ids: Sequence[str],
) -> ResultDocument:
    """Build the `execute_action` result document.

    Args:
        result: The normalized execution result.
        production: Whether Production was targeted.
        engine: `"ide"` or `"live_case"`.
        integration: The Production identifier.
        target_integration_id: The identifier the action ran against.
        action: The action display name.
        instance_id: The instance GUID.
        case: The target case.
        alert_ids: The targeted alert group identifiers.

    Returns:
        The result document.

    """
    error: dict[str, str] | None = None
    if result.status != STATUS_SUCCESS:
        error = {"code": result.error_code or "ACTION_FAILED", "message": result.error_message or "The action failed."}
    return {
        "status": result.status,
        "command": COMMAND_ACTION,
        "environment": environment_name(production=production),
        "engine": engine,
        "integration": integration,
        "target_integration_id": target_integration_id,
        "action": action,
        "instance_id": instance_id,
        "case_id": case.case_id,
        "case_type": case.case_type,
        "alert_ids": list(alert_ids),
        "result_name": result.result_name,
        "result_value": result.result_value,
        "output": result.output,
        "result_json": result.result_json,
        "result_json_raw": result.result_json_raw,
        "debug_output": result.debug_output,
        "error": error,
        "duration_ms": None,
    }


def ping_document(
    ping: PingExecutionResult,
    *,
    production: bool,
    integration: str,
    target_integration_id: str,
    instance: IntegrationInstanceInfo,
) -> ResultDocument:
    """Build the `execute_ping` result document.

    Args:
        ping: The connectivity test result.
        production: Whether Production was targeted.
        integration: The Production identifier.
        target_integration_id: The identifier the test ran against.
        instance: The tested instance.

    Returns:
        The result document.

    """
    error: dict[str, str] | None = None
    if not ping.successful:
        error = {"code": "PING_FAILED", "message": ping.message or "The connectivity test failed."}
    return {
        "status": STATUS_SUCCESS if ping.successful else STATUS_ERROR,
        "command": COMMAND_PING,
        "environment": environment_name(production=production),
        "integration": integration,
        "target_integration_id": target_integration_id,
        "instance_id": instance.identifier,
        "instance_name": instance.display_name,
        "successful": ping.successful,
        "message": ping.message,
        "error": error,
        "duration_ms": None,
    }


def list_cases_document(cases: Sequence[CaseSummary], *, include_real_cases: bool) -> ResultDocument:
    """Build the `list_cases` result document.

    Args:
        cases: The open cases.
        include_real_cases: Whether non-`TEST` cases were included.

    Returns:
        The result document.

    """
    return {
        "status": STATUS_SUCCESS,
        "command": COMMAND_LIST_CASES,
        "include_real_cases": include_real_cases,
        "cases": [
            {
                "case_id": case.case_id,
                "title": case.title,
                "case_type": case.case_type,
                "status": case.status,
                "environment": case.environment,
                "priority": case.priority,
                "create_time": case.create_time,
            }
            for case in cases
        ],
        "error": None,
        "duration_ms": None,
    }


def inspect_document(  # ruff:ignore[too-many-arguments]
    *,
    production: bool,
    integration: str,
    target_integration_id: str,
    instances: Sequence[IntegrationInstanceInfo],
    actions: Sequence[DeployedActionSummary] | None,
    action: ActionPayload | None,
    action_id: str | None = None,
) -> ResultDocument:
    """Build the `execute_inspect` result document.

    Args:
        production: Whether Production was targeted.
        integration: The Production identifier.
        target_integration_id: The resolved Staging or Production identifier.
        instances: Integration instances on the target copy.
        actions: Deployed action summaries (when inspecting the integration).
        action: Detailed action schema (when inspecting one action).
        action_id: Platform action identifier, if known.

    Returns:
        The result document.

    """
    action_payload: dict[str, Any] | None = None
    if action is not None:
        action_payload = {
            "identifier": action_id or "",
            "display_name": action.display_name,
            "is_async": action.is_async,
            "script_result_name": action.script_result_name,
            "parameters": [
                {
                    "name": p.name,
                    "param_type": p.param_type,
                    "mandatory": p.mandatory,
                    "default_value": p.default_value,
                    "optional_values": list(p.optional_values),
                    "description": p.description,
                }
                for p in action.parameters
            ],
        }
    return {
        "status": STATUS_SUCCESS,
        "command": COMMAND_INSPECT,
        "environment": environment_name(production=production),
        "integration": integration,
        "target_integration_id": target_integration_id,
        "instances": [
            {
                "identifier": inst.identifier,
                "display_name": inst.display_name,
                "environment": inst.environment,
                "configured": inst.configured,
            }
            for inst in instances
        ],
        "actions": None
        if actions is None
        else [{"identifier": a.identifier, "display_name": a.display_name} for a in actions],
        "action": action_payload,
        "error": None,
        "duration_ms": None,
    }


def suite_document(
    tests: Sequence[dict[str, Any]],
    *,
    workers: int,
    output_dir: str | None,
) -> ResultDocument:
    """Build the `execute_suite` result document.

    Args:
        tests: Per-test result entries in declaration order.
        workers: Effective worker concurrency used for the run.
        output_dir: Artifact output directory path, if configured.

    Returns:
        The suite result document.

    """
    passed: int = sum(1 for item in tests if item.get("status") == "passed")
    failed: int = sum(1 for item in tests if item.get("status") == "failed")
    skipped: int = sum(1 for item in tests if item.get("status") == "skipped")
    total: int = len(tests)
    error: dict[str, str] | None = None
    if failed:
        error = {
            "code": "SUITE_FAILED",
            "message": f"{failed} of {total} test(s) failed.",
        }
    return {
        "status": STATUS_SUCCESS if failed == 0 else STATUS_ERROR,
        "command": COMMAND_SUITE,
        "total": total,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "workers": workers,
        "output_dir": output_dir,
        "tests": list(tests),
        "error": error,
        "duration_ms": None,
    }


def error_document(command: str, *, status: str, code: str, message: str) -> ResultDocument:
    """Build the error or guardrail-block document.

    Args:
        command: The command name.
        status: `"error"` or `"blocked"`.
        code: A stable error code.
        message: The user-facing message.

    Returns:
        The result document.

    """
    return {"status": status, "command": command, "error": {"code": code, "message": message}, "duration_ms": None}


def run_with_output_boundary(
    command_name: str,
    *,
    json_mode: bool,
    fn: Callable[[], tuple[ResultDocument, int]],
) -> int:
    """Run a command body and emit exactly one result document.

    Usage errors (`typer.BadParameter`) propagate untouched so Typer exits 2
    with nothing on stdout. Ctrl-C emits a `blocked` / `INTERRUPTED` document
    and exits 130 without a traceback.

    Args:
        command_name: The command name for error documents.
        json_mode: Whether to write JSON to stdout instead of human output.
        fn: The command body, returning its result document and exit code.

    Returns:
        The exit code to use.

    Raises:
        typer.BadParameter: Re-raised untouched so the usage error exits 2.
        typer.Exit: Re-raised when the body exits with code 0.

    """
    start: float = time.monotonic()
    document: ResultDocument
    exit_code: int
    try:
        document, exit_code = fn()
    except typer.BadParameter:
        raise
    except typer.Exit as e:
        if not e.exit_code:
            raise
        message: str = f"The command exited with code {e.exit_code}; see the log on stderr for details."
        document = error_document(command_name, status=STATUS_ERROR, code="EXIT", message=message)
        exit_code = e.exit_code
    except (Exception, KeyboardInterrupt) as e:  # ruff:ignore[blind-except] - every failure becomes one document
        document, exit_code = failure_document(command_name, e)

    document["duration_ms"] = int((time.monotonic() - start) * 1000)
    if json_mode:
        sys.stdout.write(json.dumps(sanitize_json_value(document), default=str, allow_nan=False) + "\n")
        sys.stdout.flush()
    else:
        render_human(document)
    return exit_code


def sanitize_json_value(value: object) -> object:
    """Convert non-finite floats recursively to strings so strict JSON serialization never fails.

    Args:
        value: Arbitrary Python object slated for JSON encoding.

    Returns:
        An RFC 8259-safe structure with `NaN`/`Infinity` floats stringified.

    """
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {k: sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_json_value(item) for item in value]
    if isinstance(value, tuple):
        return [sanitize_json_value(item) for item in value]
    return value


def failure_document(command_name: str, error: BaseException) -> tuple[ResultDocument, int]:
    """Map a failure raised by a command body to its result document and exit code.

    Args:
        command_name: The command name for the document.
        error: The exception raised by the command body.

    Returns:
        The error or `blocked` document, and the exit code.

    """
    status: str = STATUS_ERROR
    exit_code: int = 1
    if isinstance(error, DevEnvError):
        code: str = error.code
        message: str = error.message
        exit_code = error.exit_code
        if isinstance(error, GuardrailBlockedError):
            status = STATUS_BLOCKED
    elif isinstance(error, typer.Abort):
        status, code, message, exit_code = STATUS_BLOCKED, "ABORTED", "Aborted by the user.", GUARDRAIL_EXIT_CODE
    elif isinstance(error, KeyboardInterrupt):
        status, code, exit_code = STATUS_BLOCKED, "INTERRUPTED", INTERRUPTED_EXIT_CODE
        message = "Interrupted by the user (Ctrl-C); the platform may still finish the run."
    elif isinstance(error, requests.RequestException):
        code = _request_error_code(error)
        message = f"Platform request failed: {error}"
    else:
        logger.debug("Unexpected error in %s", command_name, exc_info=error)
        code, message = "UNEXPECTED_ERROR", f"{type(error).__name__}: {error}"
    return error_document(command_name, status=status, code=code, message=message), exit_code


def _request_error_code(error: requests.RequestException) -> str:
    if isinstance(error, requests.Timeout):
        return API_TIMEOUT_CODE
    if isinstance(error, requests.ConnectionError):
        return NETWORK_ERROR_CODE
    return "API_ERROR"


def render_human(document: ResultDocument) -> None:
    """Print a result document for people, with Rich markup and emoji disabled.

    Args:
        document: The result document.

    """
    out: Console = Console(markup=False, emoji=False, highlight=False, soft_wrap=True)
    err: Console = Console(stderr=True, markup=False, emoji=False, highlight=False, soft_wrap=True)
    command: str = str(document.get("command"))
    if set(document) == set(ERROR_KEYS):
        _render_error(err, document)
        return

    if command == COMMAND_LIST_CASES:
        _render_cases(out, document)
    elif command == COMMAND_PING:
        _render_ping(out, document)
    elif command == COMMAND_INSPECT:
        _render_inspect(out, document)
    elif command == COMMAND_SUITE:
        _render_suite(out, document)
    else:
        _render_action(out, document)

    if document.get("error"):
        _render_error(err, document)


def _render_error(err: Console, document: ResultDocument) -> None:
    error: dict[str, str] = document.get("error") or {}
    label: str = "Blocked" if document.get("status") == STATUS_BLOCKED else "Error"
    err.print(f"{label} [{error.get('code', 'UNKNOWN')}]: {error.get('message', '')}")


def _render_cases(out: Console, document: ResultDocument) -> None:
    cases: list[dict[str, Any]] = document.get("cases") or []
    if not cases:
        out.print("No open cases found.")
        return
    env_width: int = max(len("ENVIRONMENT"), *(len(str(case["environment"])) for case in cases))
    out.print(f"CASE ID  TYPE      STATUS  {'ENVIRONMENT':<{env_width}}  TITLE")
    for case in cases:
        out.print(
            f"{case['case_id']:<8} {case['case_type']:<9} {case['status']:<7} "
            f"{case['environment']:<{env_width}}  {case['title']}"
        )


def _render_ping(out: Console, document: ResultDocument) -> None:
    outcome: str = "OK" if document.get("successful") else "FAILED"
    out.print(
        f"Ping {document.get('integration')} ({document.get('environment')}) "
        f"via '{document.get('instance_name')}': {outcome}"
    )
    if document.get("message"):
        out.print(str(document.get("message")))


def _render_action(out: Console, document: ResultDocument) -> None:
    out.print(
        f"{document.get('action')} on {document.get('integration')} ({document.get('environment')}, "
        f"{document.get('engine')}) case {document.get('case_id')}: {document.get('status')}"
    )
    if document.get("result_value") is not None:
        out.print(f"Result {document.get('result_name')}: {document.get('result_value')}")
    if document.get("output"):
        out.print("--- output ---")
        out.print(str(document.get("output")))
    if document.get("result_json") is not None:
        out.print("--- result_json ---")
        out.print(json.dumps(sanitize_json_value(document.get("result_json")), indent=2, default=str, allow_nan=False))
    elif document.get("result_json_raw"):
        out.print("--- result_json (raw) ---")
        out.print(str(document.get("result_json_raw")))
    if document.get("debug_output"):
        out.print("--- debug_output ---")
        out.print(str(document.get("debug_output")))


def _render_inspect(out: Console, document: ResultDocument) -> None:
    out.print(
        f"Integration {document.get('integration')} ({document.get('environment')}) "
        f"[{document.get('target_integration_id')}]"
    )
    instances: list[dict[str, Any]] = document.get("instances") or []
    out.print(f"--- instances ({len(instances)}) ---")
    for inst in instances:
        state: str = "configured" if inst.get("configured") else "unconfigured"
        out.print(
            f"  - {inst.get('display_name')} ({inst.get('identifier')}) "
            f"[env={inst.get('environment')}, {state}]"
        )
    if not instances:
        out.print("  (none)")

    action: dict[str, Any] | None = document.get("action")
    if action is not None:
        _render_inspect_action(out, action)
        return

    actions: list[dict[str, Any]] = document.get("actions") or []
    out.print(f"--- actions ({len(actions)}) ---")
    for item in actions:
        out.print(f"  - {item.get('display_name')}")
    if not actions:
        out.print("  (none)")


def _render_inspect_action(out: Console, action: dict[str, Any]) -> None:
    out.print(
        f"--- action: {action.get('display_name')} "
        f"(async={action.get('is_async')}, result={action.get('script_result_name')}) ---"
    )
    params: list[dict[str, Any]] = action.get("parameters") or []
    if not params:
        out.print("  (no parameters)")
        return
    for param in params:
        flags: list[str] = [str(param.get("param_type", "STRING"))]
        if param.get("mandatory"):
            flags.append("mandatory")
        default_val: object = param.get("default_value")
        if default_val not in {None, ""}:
            flags.append(f"default={default_val!r}")
        opts: list[str] = param.get("optional_values") or []
        if opts:
            flags.append(f"options={opts}")
        out.print(f"  - {param.get('name')} ({', '.join(flags)})")


def _render_suite(out: Console, document: ResultDocument) -> None:
    out.print(
        f"Suite summary: {document.get('passed')} passed, {document.get('failed')} failed, "
        f"{document.get('skipped')} skipped (total={document.get('total')}, "
        f"workers={document.get('workers')}, duration={document.get('duration_ms')}ms)"
    )
    if document.get("output_dir"):
        out.print(f"Artifacts: {document.get('output_dir')}")
    tests: list[dict[str, Any]] = document.get("tests") or []
    for item in tests:
        status_tag: str = str(item.get("status") or "").upper()
        target: str = (
            f"{item.get('integration')} / {item.get('action')}"
            if item.get("action")
            else f"{item.get('integration')} (ping)"
        )
        out.print(
            f"[{status_tag}] #{item.get('index')} {item.get('name')} "
            f"({target}, {item.get('environment')}, {item.get('duration_ms')}ms)"
        )
        for assertion in item.get("assertions") or []:
            if not assertion.get("passed"):
                out.print(f"    FAIL {assertion.get('name')}: {assertion.get('message')}")
