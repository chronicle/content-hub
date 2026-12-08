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

"""`mp execute ping`: resolve the deployed integration, pick a configured instance, and run its connectivity test.

Nothing is built, uploaded, or read from local files: the integration must
already be installed on the platform (see `mp push integration`).
"""

from __future__ import annotations

import dataclasses
import logging
from pathlib import Path  # ruff:ignore[typing-only-standard-library-import]
from typing import TYPE_CHECKING

from mp.execute import display
from mp.execute.flow import common
from mp.execute.guardrails import require_confirmation
from mp.execute.resolution import select_configured_instance
from mp.execute.run_config import load_run_config, resolve_effective_ping_options

if TYPE_CHECKING:
    import typer

    from mp.dev_env.interfaces import DevEnvClient
    from mp.dev_env.models import IntegrationInstanceInfo, PingExecutionResult
    from mp.execute.run_config import EffectivePingOptions, RunConfig

logger: logging.Logger = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True, slots=True)
class PingCliArgs:
    """The raw `mp execute ping` arguments, before the run-config merge."""

    integration: str
    run_config: Path | None
    instance: str | None
    production: bool
    yes: bool
    json_mode: bool


def run(ctx: typer.Context, args: PingCliArgs) -> int:
    """Run `mp execute ping` and emit its result document.

    Args:
        ctx: The Typer context, used for CLI-over-run-config precedence.
        args: The raw command arguments.

    Returns:
        0 when the connectivity test succeeded, otherwise a non-zero exit code.

    """
    return display.run_with_output_boundary(display.COMMAND_PING, json_mode=args.json_mode, fn=lambda: _run(ctx, args))


def _run(ctx: typer.Context, args: PingCliArgs) -> tuple[display.ResultDocument, int]:
    config: RunConfig | None = load_run_config(args.run_config) if args.run_config else None
    options: EffectivePingOptions = resolve_effective_ping_options(
        ctx, run_config=config, instance=args.instance, production=args.production
    )
    if options.production:
        require_confirmation(
            f"Run the connectivity test against the PRODUCTION copy of '{args.integration}'?",
            yes=args.yes,
            json_mode=args.json_mode,
        )

    client: DevEnvClient = common.connect_client()
    is_staging: bool = not options.production
    prod_id: str = common.resolve_prod_id(args.integration, client=client, production=options.production)
    target_id: str = client.target_integration_id(prod_id, is_staging=is_staging)
    instance: IntegrationInstanceInfo = select_configured_instance(
        client.get_integration_instances(prod_id, is_staging=is_staging),
        requested_instance=options.instance,
        case_environment=None,
        integration_name=prod_id,
        is_staging=is_staging,
    )
    logger.info(
        "Waiting for platform response: connectivity test of %s via '%s'...",
        prod_id,
        instance.display_name,
        extra={"markup": False},
    )
    ping: PingExecutionResult = client.execute_ping(prod_id, instance.identifier, is_staging=is_staging)
    document: display.ResultDocument = display.ping_document(
        ping, production=options.production, integration=prod_id, target_integration_id=target_id, instance=instance
    )
    return document, 0 if ping.successful else 1
