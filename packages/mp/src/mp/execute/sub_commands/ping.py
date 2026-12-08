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

from mp.execute.flow import ping as ping_flow
from mp.telemetry import track_command

INTEGRATION_HELP: str = (
    "Integration identifier, display name, or repository folder name, e.g. VirusTotal or virus_total. "
    "It must already be installed on the platform (see mp push integration)."
)
PRODUCTION_HELP: str = "Target Production instead of Staging (asks to confirm; --staging overrides a run-config)."
YES_HELP: str = "Skip confirmation prompts. Required for confirmations under --json."
JSON_HELP: str = "Write one JSON document to stdout (empty on exit-2 usage errors); logs go to stderr."


@track_command
def execute_ping(  # ruff:ignore[too-many-arguments]
    ctx: typer.Context,
    integration: Annotated[str, typer.Argument(help=INTEGRATION_HELP)],
    run_config: Annotated[
        Path | None,
        typer.Option("-f", "--run-config", help="YAML run settings; only instance and production are used."),
    ] = None,
    instance: Annotated[
        str | None,
        typer.Option("--instance", help="Integration instance display name or GUID."),
    ] = None,
    *,
    production: Annotated[
        bool,
        typer.Option("--production/--staging", "--prod", help=PRODUCTION_HELP),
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
    """Run the connectivity test (Ping) of an integration deployed in Staging or Production.

    Args:
        ctx: The Typer context.
        integration: Integration identifier, display name, or repository folder name.
        run_config: YAML run settings.
        instance: Integration instance display name or GUID.
        production: Target Production instead of Staging.
        yes: Skip confirmation prompts.
        json_mode: Write one JSON document to stdout.

    Raises:
        typer.Exit: With exit code 1 on errors, 3 on guardrail blocks, and 130 when interrupted.

    """
    exit_code: int = ping_flow.run(
        ctx,
        ping_flow.PingCliArgs(
            integration=integration,
            run_config=run_config,
            instance=instance,
            production=production,
            yes=yes,
            json_mode=json_mode,
        ),
    )
    if exit_code:
        raise typer.Exit(exit_code)
