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

from pathlib import Path  # ruff:ignore[typing-only-standard-library-import]
from typing import Annotated

import typer

from mp.execute.flow import action as action_flow
from mp.execute.guardrails import MAX_IDE_TIMEOUT_SECONDS, MAX_LIVE_CASE_TIMEOUT_SECONDS
from mp.execute.run_config import DEFAULT_ASYNC_LIVE_TIMEOUT_SECONDS, DEFAULT_TIMEOUT_SECONDS
from mp.execute.sub_commands.ping import JSON_HELP, PRODUCTION_HELP, YES_HELP
from mp.telemetry import track_command

TIMEOUT_HELP: str = (
    f"Execution or polling timeout in seconds: 1-{MAX_IDE_TIMEOUT_SECONDS}, or 1-{MAX_LIVE_CASE_TIMEOUT_SECONDS} "
    f"with --live-case. Default: {DEFAULT_TIMEOUT_SECONDS} ({DEFAULT_ASYNC_LIVE_TIMEOUT_SECONDS} for async "
    "actions with --live-case)."
)


@track_command
def execute_action(  # ruff:ignore[too-many-arguments]
    ctx: typer.Context,
    integration: Annotated[
        str | None,
        typer.Argument(
            help="Deployed integration identifier, display name, or repository folder name, e.g. VirusTotal. "
            "Optional with --list-cases."
        ),
    ] = None,
    action: Annotated[
        str | None,
        typer.Argument(help="Deployed action display name, e.g. 'Scan IP' or ScanIP. Optional with --list-cases."),
    ] = None,
    *,
    run_config: Annotated[
        Path | None,
        typer.Option("-f", "--run-config", help="YAML file with run settings and action parameters."),
    ] = None,
    case_id: Annotated[
        int | None,
        typer.Option("--case-id", help="Case to run against. Default: the newest open TEST case."),
    ] = None,
    alert_id: Annotated[
        str | None,
        typer.Option("--alert-id", help="Alert group identifier to target (only with --live-case)."),
    ] = None,
    instance: Annotated[
        str | None,
        typer.Option("--instance", help="Integration instance display name or GUID."),
    ] = None,
    param: Annotated[
        list[str] | None,
        typer.Option("-p", "--param", help='Action parameter override, repeatable: -p "Threshold=5".'),
    ] = None,
    timeout: Annotated[
        int | None,
        typer.Option("--timeout", help=TIMEOUT_HELP, show_default=False),
    ] = None,
    production: Annotated[
        bool,
        typer.Option("--production/--staging", "--prod", help=PRODUCTION_HELP),
    ] = False,
    live_case: Annotated[
        bool,
        typer.Option("--live-case", help="Run as a manual action on a live case alert (requires --production)."),
    ] = False,
    list_cases: Annotated[
        bool,
        typer.Option("--list-cases", help="List open TEST cases (or all open cases with --allow-real-case)."),
    ] = False,
    allow_real_case: Annotated[
        bool,
        typer.Option("--allow-real-case", help="Allow targeting or listing non-test cases (asks to confirm)."),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("-y", "--yes", help=YES_HELP),
    ] = False,
    json_mode: Annotated[
        bool,
        typer.Option("--json", help=JSON_HELP),
    ] = False,
) -> None:
    """Run an action of an integration deployed in Staging or Production against a test case.

    Args:
        ctx: The Typer context.
        integration: Deployed integration identifier, display name, or folder name (optional with --list-cases).
        action: Deployed action display name (optional with --list-cases).
        run_config: YAML file with run settings and action parameters.
        case_id: Case to run against.
        alert_id: Alert group identifier to target with --live-case.
        instance: Integration instance display name or GUID.
        param: Action parameter overrides.
        timeout: Execution or polling timeout in seconds.
        production: Target Production instead of Staging.
        live_case: Run as a manual action on a live case alert.
        list_cases: List open cases and exit.
        allow_real_case: Allow targeting or listing non-test cases.
        yes: Skip confirmation prompts.
        json_mode: Write one JSON document to stdout.

    Raises:
        typer.Exit: With exit code 1 on errors, 3 on guardrail blocks, and 130 when interrupted.

    """
    exit_code: int = action_flow.run(
        ctx,
        action_flow.ActionCliArgs(
            integration=integration or "",
            action=action or "",
            run_config=run_config,
            case_id=case_id,
            alert_id=alert_id,
            instance=instance,
            params=tuple(param or ()),
            timeout=timeout,
            production=production,
            live_case=live_case,
            list_cases=list_cases,
            allow_real_case=allow_real_case,
            yes=yes,
            json_mode=json_mode,
        ),
    )
    if exit_code:
        raise typer.Exit(exit_code)
