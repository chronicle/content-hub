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

import abc
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

    from mp.core.custom_types import SingleJson
    from mp.dev_env.models import (
        ActionExecutionResult,
        ActionPayload,
        CaseDetails,
        CaseSummary,
        DeployedActionSummary,
        IdeActionTestRequest,
        InstalledIntegrationInfo,
        IntegrationInstanceInfo,
        LiveCaseActionRequest,
        PingExecutionResult,
    )

DEFAULT_CASES_LIMIT: int = 20


class DevEnvClient(abc.ABC):
    """Abstract backend client for dev-env push and pull commands.

    Concrete clients (legacy BackendAPI and ChronicleClient) subclass this
    and implement all methods.

    Methods that address an installed integration take its Production
    identifier (`prod_id`) and an `is_staging` flag; the client resolves the
    Staging copy identifier (`<Id>__<Guid>`) itself through
    `target_integration_id`, so Staging instances and actions are always read
    from the Staging copy.
    """

    _staging_identifier_cache: dict[str, str] | None = None
    sync_http_deadline_seconds: ClassVar[int | None] = None
    """The gateway deadline for synchronous calls such as IDE action tests, or None when unbounded."""

    @abc.abstractmethod
    def login(self) -> None:
        """Authenticate and verify connectivity to the backend."""

    @abc.abstractmethod
    def get_integration_details(
        self,
        zip_path: Path,
        *,
        is_staging: bool = False,
    ) -> SingleJson:
        """Inspect a zipped integration package and return parsed metadata."""

    @abc.abstractmethod
    def upload_integration(
        self,
        zip_path: Path,
        integration_id: str,
        *,
        is_staging: bool = False,
    ) -> SingleJson:
        """Upload an integration package to the backend."""

    @abc.abstractmethod
    def download_integration(self, integration_name: str) -> bytes:
        """Download an integration package as raw ZIP bytes."""

    @abc.abstractmethod
    def upload_playbook(self, zip_path: Path) -> SingleJson:
        """Upload a playbook package to the backend."""

    @abc.abstractmethod
    def list_playbooks(self) -> list[SingleJson]:
        """List installed playbooks metadata."""

    @abc.abstractmethod
    def download_playbook(self, playbook_identifier: str) -> SingleJson:
        """Download a playbook definition by identifier."""

    def target_integration_id(self, prod_id: str, *, is_staging: bool) -> str:
        """Return the identifier that addresses the Production or Staging copy.

        The Staging lookup is cached per client, so repeated calls during one
        command cost a single list request.

        Args:
            prod_id: The Production integration identifier.
            is_staging: Whether to address the Staging copy.

        Returns:
            `prod_id` for Production, or the Staging copy identifier.

        """
        if not is_staging:
            return prod_id

        if self._staging_identifier_cache is None:
            self._staging_identifier_cache = {}
        key: str = prod_id.casefold()
        if key not in self._staging_identifier_cache:
            self._staging_identifier_cache[key] = self.resolve_staging_identifier(prod_id)
        return self._staging_identifier_cache[key]

    def remember_staging_identifiers(self, integrations: Iterable[InstalledIntegrationInfo]) -> None:
        """Seed the Staging identifier cache from an installed integrations listing.

        Args:
            integrations: Installed integrations whose Staging copies name their
                Production identifier.

        """
        if self._staging_identifier_cache is None:
            self._staging_identifier_cache = {}
        for item in integrations:
            if item.is_staging and item.production_identifier:
                self._staging_identifier_cache[item.production_identifier.casefold()] = item.identifier

    @abc.abstractmethod
    def get_installed_integrations(self) -> list[InstalledIntegrationInfo]:
        """List installed integrations, including Staging copies."""

    @abc.abstractmethod
    def resolve_staging_identifier(self, prod_id: str) -> str:
        """Return the `<Id>__<Guid>` identifier of the Staging copy of `prod_id`."""

    @abc.abstractmethod
    def get_integration_instances(self, prod_id: str, *, is_staging: bool) -> list[IntegrationInstanceInfo]:
        """List the instances of the Production or Staging copy of an integration."""

    @abc.abstractmethod
    def list_deployed_actions(self, prod_id: str, *, is_staging: bool) -> list[DeployedActionSummary]:
        """List the actions deployed in the Production or Staging copy of an integration."""

    @abc.abstractmethod
    def get_deployed_action(self, prod_id: str, action_id: str, *, is_staging: bool) -> ActionPayload:
        """Fetch the full script and parameter definitions of a deployed action."""

    @abc.abstractmethod
    def execute_ping(self, prod_id: str, instance_id: str, *, is_staging: bool) -> PingExecutionResult:
        """Run the connectivity test of an integration instance."""

    @abc.abstractmethod
    def list_cases(self, *, include_real_cases: bool, limit: int = DEFAULT_CASES_LIMIT) -> list[CaseSummary]:
        """List open cases, newest first; only `TEST` cases unless `include_real_cases`."""

    @abc.abstractmethod
    def get_case(self, case_id: int, *, include_alerts: bool = False) -> CaseDetails:
        """Fetch a case, and its alerts only when `include_alerts` is set."""

    @abc.abstractmethod
    def execute_ide_action_test(self, request: IdeActionTestRequest) -> ActionExecutionResult:
        """Run an action through the IDE test runner against a test case."""

    @abc.abstractmethod
    def execute_live_case_action(self, request: LiveCaseActionRequest) -> ActionExecutionResult:
        """Run an action as a manual action on a case alert and poll until it finishes."""
