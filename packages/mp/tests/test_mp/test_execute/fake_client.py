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

"""An in-memory `DevEnvClient` that follows the adapter contract, for flow tests.

It filters and orders cases like the server filter (`type='TEST' and
status='OPENED'`, newest first), keeps Staging and Production instances apart,
raises the same typed errors as the real adapters, and records every call.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any

from mp.dev_env.errors import ActionNotFoundError, CaseNotFoundError
from mp.dev_env.interfaces import DEFAULT_CASES_LIMIT, DevEnvClient
from mp.dev_env.models import (
    ActionExecutionResult,
    ActionPayload,
    CaseAlertInfo,
    CaseDetails,
    CaseSummary,
    DeployedActionSummary,
    IdeActionTestRequest,
    InstalledIntegrationInfo,
    IntegrationInstanceInfo,
    LiveCaseActionRequest,
    PingExecutionResult,
    find_staging_identifier,
)

if TYPE_CHECKING:
    from pathlib import Path

    from mp.core.custom_types import SingleJson

PROD_ID: str = "mock_integration"
STAGING_ID: str = "mock_integration__3f2b1c4e-8d7a-4e21-9b0f-1a2b3c4d5e6f"
STAGING_INSTANCE: IntegrationInstanceInfo = IntegrationInstanceInfo(
    identifier="11111111-1111-4111-8111-111111111111",
    display_name="mock_integration - Default Staging Instance",
    configured=True,
    environment="*",
)
PROD_INSTANCE: IntegrationInstanceInfo = IntegrationInstanceInfo(
    identifier="22222222-2222-4222-8222-222222222222",
    display_name="Mock Prod",
    configured=True,
    environment="Default Environment",
)


def make_case(  # ruff:ignore[too-many-arguments]
    case_id: int,
    *,
    case_type: str = "TEST",
    status: str = "OPENED",
    create_time: str = "1",
    environment: str = "Default Environment",
    alerts: tuple[CaseAlertInfo, ...] = (),
) -> CaseDetails:
    return CaseDetails(
        case_id=case_id,
        title=f"Case {case_id}",
        case_type=case_type,
        status=status,
        environment=environment,
        create_time=create_time,
        alerts=alerts,
    )


@dataclasses.dataclass
class FakeDevEnvClient(DevEnvClient):
    """Contract-following fake; tests tweak the public fields before invoking the CLI."""

    cases: list[CaseDetails] = dataclasses.field(default_factory=list)
    staging_instances: list[IntegrationInstanceInfo] = dataclasses.field(default_factory=lambda: [STAGING_INSTANCE])
    prod_instances: list[IntegrationInstanceInfo] = dataclasses.field(default_factory=lambda: [PROD_INSTANCE])
    has_staging: bool = True
    has_production: bool = True
    extra_installed: list[InstalledIntegrationInfo] = dataclasses.field(default_factory=list)
    deployed_actions: dict[str, ActionPayload] = dataclasses.field(default_factory=dict)
    ping_result: PingExecutionResult = dataclasses.field(
        default_factory=lambda: PingExecutionResult(successful=True, message="Connection established")
    )
    ide_result: ActionExecutionResult = dataclasses.field(
        default_factory=lambda: ActionExecutionResult(status="success", output="done", result_name="is_success")
    )
    live_result: ActionExecutionResult = dataclasses.field(
        default_factory=lambda: ActionExecutionResult(status="success", output="done", engine_status="COMPLETED")
    )
    execute_error: BaseException | None = None
    prod_instance_errors: list[Exception] = dataclasses.field(default_factory=list)
    calls: list[tuple[str, Any]] = dataclasses.field(default_factory=list)

    def called(self, name: str) -> list[Any]:
        return [args for call, args in self.calls if call == name]

    # `mp execute` never builds, inspects, or uploads packages: these fail loudly if it tries.
    def login(self) -> None:
        self.calls.append(("login", None))

    def get_integration_details(self, zip_path: Path, *, is_staging: bool = False) -> SingleJson:
        raise AssertionError

    def upload_integration(self, zip_path: Path, integration_id: str, *, is_staging: bool = False) -> SingleJson:
        raise AssertionError

    def download_integration(self, integration_name: str) -> bytes:
        raise AssertionError

    def upload_playbook(self, zip_path: Path) -> SingleJson:
        raise AssertionError

    def list_playbooks(self) -> list[SingleJson]:
        raise AssertionError

    def download_playbook(self, playbook_identifier: str) -> SingleJson:
        raise AssertionError

    def get_installed_integrations(self) -> list[InstalledIntegrationInfo]:
        self.calls.append(("get_installed_integrations", None))
        installed: list[InstalledIntegrationInfo] = []
        if self.has_production:
            installed.append(InstalledIntegrationInfo(PROD_ID, "Mock Integration"))
        if self.has_staging:
            installed.append(
                InstalledIntegrationInfo(STAGING_ID, "Mock Integration", is_staging=True, production_identifier=PROD_ID)
            )
        return [*installed, *self.extra_installed]

    def resolve_staging_identifier(self, prod_id: str) -> str:
        self.calls.append(("resolve_staging_identifier", prod_id))
        installed: list[InstalledIntegrationInfo] = [
            *([] if not self.has_staging else [InstalledIntegrationInfo(STAGING_ID, "", True, PROD_ID)]),
            *self.extra_installed,
        ]
        return find_staging_identifier(prod_id, installed)

    def get_integration_instances(self, prod_id: str, *, is_staging: bool) -> list[IntegrationInstanceInfo]:
        self.calls.append(("get_integration_instances", (self.target_integration_id(prod_id, is_staging=is_staging))))
        if not is_staging and self.prod_instance_errors:
            raise self.prod_instance_errors.pop(0)
        return list(self.staging_instances if is_staging else self.prod_instances)

    def list_deployed_actions(self, prod_id: str, *, is_staging: bool) -> list[DeployedActionSummary]:
        self.calls.append(("list_deployed_actions", self.target_integration_id(prod_id, is_staging=is_staging)))
        return [DeployedActionSummary(action_id, p.display_name) for action_id, p in self.deployed_actions.items()]

    def get_deployed_action(self, prod_id: str, action_id: str, *, is_staging: bool) -> ActionPayload:
        self.calls.append((
            "get_deployed_action",
            (self.target_integration_id(prod_id, is_staging=is_staging), action_id),
        ))
        if action_id not in self.deployed_actions:
            msg: str = f"Action {action_id} was not found."
            raise ActionNotFoundError(msg)
        return self.deployed_actions[action_id]

    def execute_ping(self, prod_id: str, instance_id: str, *, is_staging: bool) -> PingExecutionResult:
        self.calls.append(("execute_ping", (self.target_integration_id(prod_id, is_staging=is_staging), instance_id)))
        return self.ping_result

    def list_cases(self, *, include_real_cases: bool, limit: int = DEFAULT_CASES_LIMIT) -> list[CaseSummary]:
        self.calls.append(("list_cases", include_real_cases))
        matching: list[CaseDetails] = [
            c for c in self.cases if c.status == "OPENED" and (include_real_cases or c.case_type == "TEST")
        ]
        matching.sort(key=lambda c: int(c.create_time), reverse=True)
        return [
            CaseSummary(
                case_id=c.case_id,
                title=c.title,
                case_type=c.case_type,
                status=c.status,
                environment=c.environment,
                priority=c.priority,
                create_time=c.create_time,
            )
            for c in matching[:limit]
        ]

    def get_case(self, case_id: int, *, include_alerts: bool = False) -> CaseDetails:
        self.calls.append(("get_case", case_id))
        if include_alerts:
            self.calls.append(("get_case_alerts", case_id))
        for case in self.cases:
            if case.case_id == case_id:
                return case if include_alerts else dataclasses.replace(case, alerts=())
        msg: str = f"Case {case_id} was not found."
        raise CaseNotFoundError(msg)

    def execute_ide_action_test(self, request: IdeActionTestRequest) -> ActionExecutionResult:
        self.calls.append((
            "execute_ide_action_test",
            (self.target_integration_id(request.prod_id, is_staging=request.is_staging), request),
        ))
        if self.execute_error is not None:
            raise self.execute_error
        return self.ide_result

    def execute_live_case_action(self, request: LiveCaseActionRequest) -> ActionExecutionResult:
        self.calls.append(("execute_live_case_action", request))
        if self.execute_error is not None:
            raise self.execute_error
        return self.live_result
