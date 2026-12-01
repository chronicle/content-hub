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

from mp.execute.flow import suite as suite_flow
from mp.execute.sub_commands.action import TIMEOUT_HELP
from mp.execute.sub_commands.ping import JSON_HELP, PRODUCTION_HELP, YES_HELP
from mp.execute.suite import MAX_WORKERS, MIN_WORKERS
from mp.telemetry import track_command


@track_command
def execute_suite(  # ruff:ignore[too-many-arguments]
    ctx: typer.Context,
    paths: Annotated[
        list[Path],
        typer.Argument(
            help="One or more YAML test or suite files, or directories scanned recursively for *.yaml/*.yml."
        ),
    ],
    *,
    integration: Annotated[
        str | None,
        typer.Option("-i", "--integration", help="Override the target integration for all tests in the suite."),
    ] = None,
    case_id: Annotated[
        int | None,
        typer.Option("--case-id", help="Override the case ID for all action tests."),
    ] = None,
    alert_id: Annotated[
        str | None,
        typer.Option("--alert-id", help="Override the alert group identifier for live-case action tests."),
    ] = None,
    instance: Annotated[
        str | None,
        typer.Option("--instance", help="Override the integration instance display name or GUID."),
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
        typer.Option("--live-case", help="Run action tests as live-case manual actions (requires --production)."),
    ] = False,
    allow_real_case: Annotated[
        bool,
        typer.Option("--allow-real-case", help="Allow targeting non-test cases (asks once upfront to confirm)."),
    ] = False,
    name_filter: Annotated[
        str | None,
        typer.Option("-k", "--filter", help="Run only tests whose name, action, or integration contains this text."),
    ] = None,
    workers: Annotated[
        int,
        typer.Option(
            "-w",
            "--workers",
            help=f"Parallel worker threads ({MIN_WORKERS}-{MAX_WORKERS}). Each worker uses its own client.",
        ),
    ] = MIN_WORKERS,
    fail_fast: Annotated[
        bool,
        typer.Option("-x", "--fail-fast", help="Stop running remaining tests after the first failure."),
    ] = False,
    output_dir: Annotated[
        Path | None,
        typer.Option(
            "-o",
            "--output-dir",
            help="Write suite_results.json and per-test result.json/debug.log artifacts to this directory.",
        ),
    ] = None,
    yes: Annotated[
        bool,
        typer.Option("-y", "--yes", help=YES_HELP),
    ] = False,
    json_mode: Annotated[
        bool,
        typer.Option("--json", help=JSON_HELP),
    ] = False,
) -> None:
    """Run a YAML suite of deployed action and ping tests with declarative assertions.

    Args:
        ctx: The Typer context.
        paths: One or more YAML files or directories.
        integration: Optional integration override for all tests.
        case_id: Optional case ID override for action tests.
        alert_id: Optional alert group ID override for live-case tests.
        instance: Optional instance name or GUID override.
        timeout: Optional execution or polling timeout override.
        production: Override environment to Production (`--staging` forces Staging).
        live_case: Run action tests as live-case manual actions.
        allow_real_case: Allow targeting non-test cases.
        name_filter: Case-insensitive substring filter.
        workers: Parallel worker count (1-5).
        fail_fast: Stop after the first failed test.
        output_dir: Optional directory for JSON and debug log artifacts.
        yes: Skip confirmation prompts.
        json_mode: Write one JSON document to stdout.

    Raises:
        typer.Exit: With exit code 1 on test/runtime failures, 3 on guardrail blocks,
            and 130 when interrupted.

    """
    exit_code: int = suite_flow.run(
        ctx,
        suite_flow.SuiteCliArgs(
            paths=tuple(paths),
            integration=integration,
            case_id=case_id,
            alert_id=alert_id,
            instance=instance,
            timeout=timeout,
            production=production,
            live_case=live_case,
            allow_real_case=allow_real_case,
            name_filter=name_filter,
            workers=workers,
            fail_fast=fail_fast,
            output_dir=output_dir,
            yes=yes,
            json_mode=json_mode,
        ),
    )
    if exit_code:
        raise typer.Exit(exit_code)
