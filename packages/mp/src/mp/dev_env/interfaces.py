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
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

    import requests

    from mp.core.custom_types import SingleJson

_ATTACHED_DELETE_STATUS: int = 2


def raise_for_failed_delete_response(resp: requests.Response) -> None:
    """Raise RuntimeError if a DeleteWorkflows HTTP 200 payload reports per-item failures.

    Args:
        resp: HTTP response returned by the playbook deletion endpoint.

    Raises:
        RuntimeError: If any workflow item failed deletion or is attached to a case.

    """
    try:
        body: Any = resp.json()
    except ValueError:
        return
    raw_results: Any = body.get("results") if isinstance(body, dict) else (body if isinstance(body, list) else None)
    if not isinstance(raw_results, list):
        return
    failures: list[str] = []
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        status: Any = item.get("status")
        is_attached: bool = (isinstance(status, str) and status.strip().upper() == "ATTACHED") or (
            isinstance(status, int) and not isinstance(status, bool) and status == _ATTACHED_DELETE_STATUS
        )
        if item.get("failed") is True or is_attached:
            wf_id: str = str(item.get("identifier") or "<unknown>")
            err_msg: str = str(item.get("errorMessage") or f"status={status}")
            failures.append(f"{wf_id} ({err_msg})")
    if failures:
        msg: str = f"Failed to delete workflow(s): {', '.join(failures)}"
        raise RuntimeError(msg)


class DevEnvClient(abc.ABC):
    """Abstract backend client for dev-env push and pull commands.

    Concrete clients (legacy BackendAPI and ChronicleClient) subclass this
    and implement all methods.
    """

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
    def download_integration(self, integration_name: str, *, is_staging: bool = False) -> bytes:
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

    @abc.abstractmethod
    def list_playbook_categories(self) -> list[SingleJson]:
        """List all playbook categories (folders) in the backend."""

    @abc.abstractmethod
    def create_playbook_category(self, name: str) -> SingleJson:
        """Create a new playbook category (folder) in the backend."""

    @abc.abstractmethod
    def move_playbooks_to_category(self, category_id: int, identifiers: list[str]) -> None:
        """Move one or more playbooks to the specified category ID."""

    @abc.abstractmethod
    def get_playbook_full_info(self, playbook_identifier: str) -> SingleJson:
        """Fetch full workflow definition details by identifier."""

    @abc.abstractmethod
    def save_playbook_definition(self, workflow_definition: SingleJson) -> SingleJson:
        """Save or update a workflow definition in place."""

    @abc.abstractmethod
    def delete_playbooks(self, identifiers: list[str]) -> None:
        """Delete one or more playbooks or blocks by identifier."""

    @abc.abstractmethod
    def list_integration_instances(self, integration_id: str = "-") -> list[SingleJson]:
        """List integration instances for a given integration identifier or all ('-')."""

    @abc.abstractmethod
    def get_internal_integration_identifiers(self, *, include_display_name: bool = False) -> frozenset[str]:
        """Return normalized identifiers of internally managed integrations on the backend."""

    def is_internal_integration(self, integration_name: str, *, include_display_name: bool = False) -> bool:
        """Return True if the given integration is internally managed on the backend.

        Args:
            integration_name: Integration identifier or display name to check.
            include_display_name: Whether to also match against integration display names.

        Returns:
            True if the integration is internally managed, False otherwise.

        """
        target: str = integration_name.strip().casefold()
        if not target:
            return False
        return target in self.get_internal_integration_identifiers(include_display_name=include_display_name)
