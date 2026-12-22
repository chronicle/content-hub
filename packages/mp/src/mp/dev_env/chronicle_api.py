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

"""GCP-native Chronicle API client for the dev-env commands."""

from __future__ import annotations

import base64
import logging
import time
from typing import TYPE_CHECKING, Any

import google.auth
import requests
import typer
from google.auth.transport.requests import AuthorizedSession

from mp.dev_env.chronicle_models import (
    ExportResponse,
    Integration,
    ListIntegrationsResponse,
    WorkflowMenuCardsResponse,
)
from mp.dev_env.interfaces import DevEnvClient, raise_for_failed_delete_response
from mp.dev_env.internal_integrations import (
    collect_internal_integration_identifiers,
    is_internal_integration_zip,
    is_internal_integration_zip_bytes,
    raise_internal_integration_error,
)

logger: logging.Logger = logging.getLogger(__name__)


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from mp.core.custom_types import SingleJson


CLOUD_PLATFORM_SCOPE: str = "https://www.googleapis.com/auth/cloud-platform"
SERVICE_UNAVAILABLE_STATUS: int = 503
DEFAULT_TIMEOUT: int = 60
UPLOAD_TIMEOUT: int = 120


class ChronicleClient(DevEnvClient):
    """Talks to the Chronicle API using GCP Application Default Credentials."""

    def __init__(
        self,
        project: str,
        location: str,
        instance: str,
        credentials_file: str | None = None,
        scopes: list[str] | None = None,
    ) -> None:
        """Initialize the Chronicle client.

        Args:
            project: GCP project ID that owns the Chronicle instance.
            location: Chronicle region (e.g. us, europe).
            instance: Chronicle instance UUID.
            credentials_file: Optional path to a GCP credentials JSON file.
            scopes: OAuth2 scopes to request.

        """
        self.location: str = location.lower()
        self.credentials_file: str | None = credentials_file
        self.scopes: list[str] = scopes or [CLOUD_PLATFORM_SCOPE]
        self.base_url: str = f"https://{self.location}-chronicle.googleapis.com"
        self.instance_name: str = (
            f"projects/{project}/locations/{self.location}/instances/{instance}"
        )
        self.session: requests.Session = self._build_authorized_session()

    def _build_authorized_session(self) -> requests.Session:
        try:
            if self.credentials_file:
                credentials: Any
                credentials, _ = google.auth.load_credentials_from_file(
                    self.credentials_file,
                    scopes=self.scopes,
                )
            else:
                credentials, _ = google.auth.default(scopes=self.scopes)
        except Exception as exc:
            logger.exception("Failed to resolve GCP credentials.")
            raise typer.Exit(1) from exc

        return AuthorizedSession(credentials)

    def _endpoint(
        self,
        suffix: str,
        *,
        version: str = "v1",
        upload: bool = False,
    ) -> str:
        prefix: str = "/upload" if upload else ""
        return f"{self.base_url}{prefix}/{version}/{self.instance_name}/{suffix}"

    def login(self) -> None:
        """Verify connectivity and credentials with an authenticated request."""
        url: str = self._endpoint("integrations")
        resp: requests.Response = self.session.get(
            url, params={"pageSize": 1}, timeout=DEFAULT_TIMEOUT
        )
        resp.raise_for_status()

    def list_integrations(self, *, max_pages: int = 100) -> list[Integration]:
        """List all integrations installed in the instance.

        Args:
            max_pages: Maximum number of pages to retrieve to prevent infinite loops.

        Returns:
            The list of Integration resources.

        """
        url: str = self._endpoint("integrations")
        params: SingleJson = {"pageSize": 1000}
        results: list[Integration] = []

        for _ in range(max_pages):
            resp: requests.Response = self.session.get(
                url, params=params, timeout=DEFAULT_TIMEOUT
            )
            resp.raise_for_status()
            page: ListIntegrationsResponse = ListIntegrationsResponse.model_validate(
                resp.json()
            )
            results.extend(page.integrations)
            if not page.next_page_token:
                return results
            params = {**params, "pageToken": page.next_page_token}

        logger.warning(
            "Reached maximum pagination limit (%d pages) while listing integrations.",
            max_pages,
        )
        return results

    def list_integration_instances(self, integration_id: str = "-", *, max_pages: int = 100) -> list[SingleJson]:
        """List integration instances for a given integration identifier or all ('-').

        Args:
            integration_id: Integration identifier, or '-' to list across all integrations.
            max_pages: Maximum number of pages to retrieve to prevent infinite loops.

        Returns:
            list[SingleJson]: Raw integration instance dictionaries from Chronicle API.

        """
        url: str = self._endpoint(f"integrations/{integration_id}/integrationInstances")
        params: SingleJson = {"pageSize": 1000}
        results: list[SingleJson] = []

        for _ in range(max_pages):
            resp: requests.Response = self.session.get(url, params=params, timeout=DEFAULT_TIMEOUT)
            resp.raise_for_status()
            body: Any = resp.json()
            if not isinstance(body, dict):
                return results
            items: Any = body.get("integrationInstances") or []
            if isinstance(items, list):
                results.extend(item for item in items if isinstance(item, dict))
            next_token: Any = body.get("nextPageToken")
            if not next_token:
                return results
            params = {**params, "pageToken": next_token}

        logger.warning("Reached maximum pagination limit (%d pages) while listing integration instances.", max_pages)
        return results

    def get_internal_integration_identifiers(self, *, include_display_name: bool = False) -> frozenset[str]:
        """Return normalized identifiers of internally managed integrations in the instance.

        Args:
            include_display_name: Whether to also include integration display names.

        Returns:
            Frozenset of normalized internal integration identifiers.

        """
        items: list[Integration] = self.list_integrations()
        return collect_internal_integration_identifiers(
            (item.model_dump(by_alias=True) for item in items),
            include_display_name=include_display_name,
        )

    def _resolve_integration_name(self, integration: str, *, is_staging: bool = False) -> str:
        target: str = integration.strip().lower()
        items: list[Integration] = self.list_integrations()
        internal_ids: frozenset[str] = collect_internal_integration_identifiers(
            (item.model_dump(by_alias=True) for item in items),
            include_display_name=False,
        )
        for item in items:
            if item.name and _matches_integration(item, target, is_staging=is_staging):
                if _is_chronicle_item_internal(item, internal_ids):
                    raise_internal_integration_error(integration, operation="pull")
                return item.name

        if not is_staging:
            for item in items:
                if item.name and _matches_integration(item, target):
                    if _is_chronicle_item_internal(item, internal_ids):
                        raise_internal_integration_error(integration, operation="pull")
                    logger.warning(
                        "Production integration '%s' not found; falling back to staged '%s'.",
                        integration,
                        item.name,
                    )
                    return item.name
        else:
            for item in items:
                if (
                    item.name
                    and _matches_integration(item, target)
                    and _is_chronicle_item_internal(item, internal_ids)
                ):
                    raise_internal_integration_error(integration, operation="pull")

        logger.error(
            "Integration '%s' not found in instance %s.",
            integration,
            self.instance_name,
        )
        raise typer.Exit(1)

    def download_integration(self, integration_name: str, *, is_staging: bool = False) -> bytes:
        """Export an integration package and return raw ZIP bytes.

        Args:
            integration_name: The integration name or identifier to export.
            is_staging: Whether to prefer staged integration packages.

        Returns:
            The integration package as raw ZIP bytes.

        """
        name: str = self._resolve_integration_name(integration_name, is_staging=is_staging)
        url: str = f"{self.base_url}/v1/{name}:export"
        resp: requests.Response = self.session.get(
            url, params={"alt": "media"}, timeout=DEFAULT_TIMEOUT
        )
        resp.raise_for_status()
        zip_bytes: bytes = _extract_zip_bytes(resp)
        if is_internal_integration_zip_bytes(zip_bytes):
            raise_internal_integration_error(integration_name, operation="pull")
        return zip_bytes

    def get_integration_details(
        self,
        zip_path: Path,
        *,
        is_staging: bool = False,
    ) -> SingleJson:
        """Parse an integration package and return metadata without importing.

        Args:
            zip_path: Path to the integration package ZIP.
            is_staging: Whether to inspect against staging.

        Returns:
            The parsed integration details from the backend.

        """
        url: str = self._endpoint(
            "integrations:extractIntegrationDetails",
            version="v1alpha",
            upload=True,
        )
        details: SingleJson = self._media_upload(
            url,
            zip_path,
            params={"staging": is_staging},
        )
        if isinstance(details, dict):
            identifier: Any = (
                details.get("integrationIdentifier") or details.get("identifier")
            )
            details.setdefault("identifier", identifier)
        return details

    def upload_integration(
        self,
        zip_path: Path,
        integration_id: str,
        *,
        is_staging: bool = False,
    ) -> SingleJson:
        """Import an integration package into the instance.

        Args:
            zip_path: Path to the integration package ZIP.
            integration_id: The integration identifier.
            is_staging: Whether to import in staging mode.

        Returns:
            The backend import response.

        Raises:
            requests.exceptions.HTTPError: If the upload fails and cannot be verified.

        """
        if is_internal_integration_zip(zip_path):
            raise_internal_integration_error(integration_id, operation="push")

        logger.debug(
            "Importing integration %s (staging=%s)",
            integration_id,
            is_staging,
        )
        url: str = self._endpoint(
            "integrations:import",
            version="v1alpha",
            upload=True,
        )
        try:
            return self._media_upload(url, zip_path, params={"staging": is_staging})
        except requests.exceptions.HTTPError as err:
            if err.response is not None and err.response.status_code == SERVICE_UNAVAILABLE_STATUS:
                logger.warning(
                    "Upload gateway timed out (503). Verifying if %s is installed on Chronicle...",
                    integration_id,
                )
                if self._wait_for_integration_installed(
                    integration_id, is_staging=is_staging
                ):
                    logger.info("Verified %s is successfully installed.", integration_id)
                    return {"integration": integration_id, "status": "installed"}
            raise

    def upload_playbook(self, zip_path: Path) -> SingleJson:
        """Import playbook definitions from a ZIP into the instance.

        Args:
            zip_path: Path to the playbook definitions ZIP.

        Returns:
            The backend import response.

        Raises:
            requests.exceptions.HTTPError: If the upload fails and cannot be verified.

        """
        url: str = self._endpoint(
            "legacyPlaybooks:legacyImportDefinitions",
            version="v1alpha",
            upload=True,
        )
        try:
            return self._media_upload(url, zip_path)
        except requests.exceptions.HTTPError as err:
            if err.response is not None and err.response.status_code == SERVICE_UNAVAILABLE_STATUS:
                name: str = zip_path.stem
                logger.warning(
                    "Upload gateway timed out (503). Verifying if playbook %s is installed on Chronicle...",
                    name,
                )
                if self._wait_for_playbook_installed(name):
                    logger.info("Verified playbook %s is successfully installed.", name)
                    return {"playbook": name, "status": "installed"}
            raise

    def _wait_for_integration_installed(
        self,
        integration_id: str,
        *,
        is_staging: bool = False,
    ) -> bool:
        target: str = integration_id.strip().lower()

        def _check() -> bool:
            return any(
                _matches_integration(item, target, is_staging=is_staging)
                for item in self.list_integrations()
            )

        return _poll_until(_check)

    def _wait_for_playbook_installed(
        self,
        playbook_name: str,
    ) -> bool:
        target: str = playbook_name.strip().lower()

        def _check() -> bool:
            return any(
                target in {
                    (card.get("name") or "").lower(),
                    (card.get("identifier") or "").lower(),
                }
                for card in self.list_playbooks()
            )

        return _poll_until(_check)

    def list_playbooks(self) -> list[SingleJson]:
        """List installed playbook and workflow menu cards.

        Returns:
            A list of dicts with name and identifier for each playbook.

        """
        url: str = self._endpoint(
            "legacyPlaybooks:legacyGetWorkflowMenuCardsWithEnvFilter",
            version="v1alpha",
        )
        payload: dict[str, list[str]] = {"legacyPayload": ["REGULAR", "NESTED"]}
        resp: requests.Response = self.session.post(
            url, json=payload, timeout=DEFAULT_TIMEOUT
        )
        resp.raise_for_status()
        cards: WorkflowMenuCardsResponse = (
            WorkflowMenuCardsResponse.model_validate(resp.json())
        )
        return [
            card.model_dump(by_alias=True, exclude_none=True)
            for card in cards.payload
            if card.name and card.identifier
        ]

    def download_playbook(self, playbook_identifier: str) -> SingleJson:
        """Export a playbook definition by identifier.

        Args:
            playbook_identifier: The identifier of the playbook to export.

        Returns:
            A dict with a base64-encoded 'blob' of the exported definitions ZIP.

        """
        url: str = self._endpoint(
            "legacyPlaybooks:legacyExportDefinitions",
            version="v1alpha",
        )
        params: dict[str, str] = {
            "identifiers": playbook_identifier,
            "alt": "media",
        }
        resp: requests.Response = self.session.get(
            url, params=params, timeout=DEFAULT_TIMEOUT
        )
        resp.raise_for_status()
        encoded_blob: str = base64.b64encode(_extract_zip_bytes(resp)).decode()
        return {"blob": encoded_blob}

    def list_playbook_categories(self) -> list[SingleJson]:
        """List all playbook categories (folders) from the Chronicle instance.

        Returns:
            list[SingleJson]: Category metadata objects.

        """
        url: str = self._endpoint("legacyPlaybooks:legacyGetWorkflowCategories", version="v1alpha")
        resp: requests.Response = self.session.get(url, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        body: Any = resp.json()
        raw_items: list[SingleJson] = (body.get("payload") or []) if isinstance(body, dict) else (body or [])
        normalized: list[SingleJson] = []
        for cat in raw_items:
            if isinstance(cat, dict):
                entry: SingleJson = dict(cat)
                raw_id: Any = entry.get("id")
                if raw_id is not None and not isinstance(raw_id, bool):
                    entry["id"] = int(raw_id)
                normalized.append(entry)
        return normalized

    def create_playbook_category(self, name: str) -> SingleJson:
        """Create a new playbook category (folder) on the Chronicle instance.

        Args:
            name: The category display name.

        Returns:
            SingleJson: The created category metadata.

        """
        url: str = self._endpoint("legacyPlaybooks:legacyAddOrUpdatePlaybookCategory", version="v1alpha")
        now_ms: int = int(time.time() * 1000)
        payload: SingleJson = {
            "id": 0,
            "name": name,
            "creationTimeUnixTimeInMs": now_ms,
            "modificationTimeUnixTimeInMs": now_ms,
            "isDefaultCategory": False,
            "type": "REGULAR",
        }
        resp: requests.Response = self.session.post(url, json=payload, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        created: SingleJson = resp.json()
        raw_created_id: Any = created.get("id")
        if raw_created_id is not None and not isinstance(raw_created_id, bool):
            created["id"] = int(raw_created_id)
        return created

    def move_playbooks_to_category(self, category_id: int, identifiers: list[str]) -> None:
        """Move playbooks to a specific category ID on the Chronicle instance.

        Args:
            category_id: Target category numeric ID.
            identifiers: Playbook identifiers to move.

        """
        if not identifiers:
            return
        url: str = self._endpoint("legacyPlaybooks:legacyMoveDefinitionsToCategory", version="v1alpha")
        payload: SingleJson = {"category": category_id, "identifiers": identifiers}
        resp: requests.Response = self.session.post(url, json=payload, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()

    def get_playbook_full_info(self, playbook_identifier: str) -> SingleJson:
        """Fetch full workflow definition details by identifier.

        Args:
            playbook_identifier: Playbook or block UUID.

        Returns:
            SingleJson: Full workflow definition object.

        """
        url: str = self._endpoint("legacyPlaybooks:legacyGetWorkflowFullInfoByIdentifier", version="v1alpha")
        resp: requests.Response = self.session.get(
            url, params={"workflowIdentifier": playbook_identifier}, timeout=DEFAULT_TIMEOUT
        )
        resp.raise_for_status()
        data: SingleJson = resp.json()
        return data

    def save_playbook_definition(self, workflow_definition: SingleJson) -> SingleJson:
        """Save or update a workflow definition in place.

        Args:
            workflow_definition: Full workflow definition object.

        Returns:
            SingleJson: Saved workflow definition object.

        """
        url: str = self._endpoint("legacyPlaybooks:legacySaveWorkflowDefinitions", version="v1alpha")
        resp: requests.Response = self.session.post(url, json=workflow_definition, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        data: SingleJson = resp.json()
        return data

    def delete_playbooks(self, identifiers: list[str]) -> None:
        """Delete one or more playbooks or blocks by identifier.

        Args:
            identifiers: Playbook or block UUIDs to delete.

        """
        if not identifiers:
            return
        url: str = self._endpoint("legacyPlaybooks:legacyDeleteWorkflows", version="v1alpha")
        resp: requests.Response = self.session.post(url, json={"identifiers": identifiers}, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        raise_for_failed_delete_response(resp)

    def _media_upload(
        self,
        url: str,
        zip_path: Path,
        params: SingleJson | None = None,
    ) -> SingleJson:
        files: dict[str, tuple[str, bytes, str]] = {
            "file": (zip_path.name, zip_path.read_bytes(), "application/zip")
        }
        query: dict[str, str] = {
            key: str(value).lower() if isinstance(value, bool) else str(value)
            for key, value in (params or {}).items()
        }
        resp: requests.Response = self.session.post(
            url,
            params=query or None,
            files=files,
            timeout=UPLOAD_TIMEOUT,
        )
        resp.raise_for_status()
        data: SingleJson = resp.json()
        return data


def _is_chronicle_item_internal(item: Integration, internal_ids: frozenset[str]) -> bool:
    if item.internal is True:
        return True
    candidates: tuple[str | None, ...] = (
        item.identifier,
        item.production_identifier,
        item.name.rsplit("/", 1)[-1] if item.name else None,
    )
    return any(
        candidate.strip().casefold() in internal_ids
        for candidate in candidates
        if candidate and candidate.strip()
    )


def _matches_integration(
    item: Integration,
    target: str,
    *,
    is_staging: bool | None = None,
) -> bool:
    """Check if an integration matches the target name, identifier, or production identifier.

    Args:
        item: The Integration model to inspect.
        target: The target name or identifier in lowercase.
        is_staging: If specified, filter by whether the integration is staged.

    Returns:
        True if the integration matches the target, False otherwise.

    """
    if not item.name:
        return False
    if is_staging is not None and bool(item.staging) != is_staging:
        return False
    candidates: set[str] = {
        (item.display_name or "").lower(),
        (item.identifier or "").lower(),
        (item.production_identifier or "").lower(),
        item.name.rsplit("/", 1)[-1].lower(),
    }
    return target in candidates


def _poll_until(
    predicate: Callable[[], bool],
    *,
    max_attempts: int = 5,
    delay_seconds: float = 2.0,
) -> bool:
    """Poll a predicate function at intervals until it returns True or attempts are exhausted.

    Args:
        predicate: Zero-argument function returning True on success.
        max_attempts: Maximum number of polling attempts before giving up.
        delay_seconds: Interval in seconds between attempts.

    Returns:
        True if predicate returned True within max_attempts, False otherwise.

    """
    for attempt in range(max_attempts):
        time.sleep(delay_seconds)
        try:
            if predicate():
                return True
        except requests.RequestException:
            logger.debug("Polling attempt %d failed with request exception", attempt)
    return False


def _extract_zip_bytes(resp: requests.Response) -> bytes:
    """Extract raw ZIP bytes from an HTTP response or inline base64 JSON envelope.

    Args:
        resp: The HTTP response from the Chronicle export API.

    Returns:
        The decoded raw ZIP package bytes.

    Raises:
        typer.Exit: If the export response contains no inline media content.

    """
    content_type: str = resp.headers.get("Content-Type", "").lower()
    if "application/json" not in content_type:
        return resp.content

    envelope: ExportResponse = ExportResponse.model_validate(resp.json())
    if envelope.media and envelope.media.inline is not None:
        return envelope.media.inline

    logger.error("Export returned no inline media content.")
    raise typer.Exit(1)
