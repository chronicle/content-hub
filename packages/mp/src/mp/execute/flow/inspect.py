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

"""`mp execute inspect`: read-only schema lookup for deployed integrations and actions.

Resolves the integration on the tenant (Staging by default, Production with
`--production`) and returns configured/unconfigured instances plus either the
deployed action list or the full parameter schema of one action. Nothing is
executed, built, or modified.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING

from mp.execute import display
from mp.execute.flow import common
from mp.execute.resolution import match_remote_action

if TYPE_CHECKING:
    from mp.dev_env.interfaces import DevEnvClient
    from mp.dev_env.models import ActionPayload, DeployedActionSummary, IntegrationInstanceInfo


@dataclasses.dataclass(frozen=True, slots=True)
class InspectCliArgs:
    """The raw `mp execute inspect` arguments."""

    integration: str
    action: str | None
    production: bool
    json_mode: bool


def run(args: InspectCliArgs) -> int:
    """Run `mp execute inspect` and emit its result document.

    Args:
        args: The raw command arguments.

    Returns:
        0 on success, 1 on errors, 130 when interrupted.

    """
    return display.run_with_output_boundary(
        display.COMMAND_INSPECT,
        json_mode=args.json_mode,
        fn=lambda: _run(args),
    )


def _run(args: InspectCliArgs) -> tuple[display.ResultDocument, int]:
    client: DevEnvClient = common.connect_client()
    is_staging: bool = not args.production
    prod_id: str = common.resolve_prod_id(args.integration, client=client, production=args.production)
    target_id: str = client.target_integration_id(prod_id, is_staging=is_staging)
    instances: list[IntegrationInstanceInfo] = client.get_integration_instances(prod_id, is_staging=is_staging)
    actions: list[DeployedActionSummary] = client.list_deployed_actions(prod_id, is_staging=is_staging)

    action_detail: ActionPayload | None = None
    action_id: str | None = None
    if args.action is not None:
        summary: DeployedActionSummary = match_remote_action(args.action, actions)
        action_id = summary.identifier
        action_detail = client.get_deployed_action(prod_id, summary.identifier, is_staging=is_staging)

    document: display.ResultDocument = display.inspect_document(
        production=args.production,
        integration=prod_id,
        target_integration_id=target_id,
        instances=instances,
        actions=actions if action_detail is None else None,
        action=action_detail,
        action_id=action_id,
    )
    return document, 0
