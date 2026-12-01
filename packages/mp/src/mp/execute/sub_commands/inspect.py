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

from typing import Annotated

import typer

from mp.execute.flow import inspect as inspect_flow
from mp.execute.sub_commands.ping import INTEGRATION_HELP, JSON_HELP
from mp.telemetry import track_command

INSPECT_PRODUCTION_HELP: str = "Inspect the Production copy instead of Staging (read-only; no confirmation required)."


@track_command
def execute_inspect(
    integration: Annotated[str, typer.Argument(help=INTEGRATION_HELP)],
    action: Annotated[
        str | None,
        typer.Argument(
            help="Optional deployed action display name to inspect its parameters, defaults, and DDL options."
        ),
    ] = None,
    *,
    production: Annotated[
        bool,
        typer.Option("--production/--staging", "--prod", help=INSPECT_PRODUCTION_HELP),
    ] = False,
    json_mode: Annotated[
        bool,
        typer.Option("--json", help=JSON_HELP),
    ] = False,
) -> None:
    """Inspect instances, actions, and parameter schemas of a deployed integration.

    Args:
        integration: Deployed integration identifier, display name, or folder name.
        action: Optional action name to inspect in detail.
        production: Target Production instead of Staging.
        json_mode: Write one JSON document to stdout.

    Raises:
        typer.Exit: With exit code 1 on errors and 130 when interrupted.

    """
    exit_code: int = inspect_flow.run(
        inspect_flow.InspectCliArgs(
            integration=integration,
            action=action,
            production=production,
            json_mode=json_mode,
        )
    )
    if exit_code:
        raise typer.Exit(exit_code)
