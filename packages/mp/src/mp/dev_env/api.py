# Copyright 2025 Google LLC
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

import base64
import logging
from http import HTTPStatus
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import requests
import typer
import urllib3

from mp.dev_env.interfaces import DevEnvClient, raise_for_failed_delete_response
from mp.dev_env.internal_integrations import (
    collect_internal_integration_identifiers,
    is_internal_integration_zip,
    is_internal_integration_zip_bytes,
    raise_internal_integration_error,
)

logger: logging.Logger = logging.getLogger(__name__)


DEFAULT_TIMEOUT: int = 60

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


class BackendAPI(DevEnvClient):  # ruff:ignore[too-many-public-methods]
    """Handles backend API operations for the dev environment."""

    def __init__(
        self,
        api_root: str,
        username: str | None = None,
        password: str | None = None,
        api_key: str | None = None,
    ) -> None:
        """Initialize the BackendAPI with credentials and API root.

        Args:
            api_root: The API root URL.
            username: The username for authentication (required if using username/password auth).
            password: The password for authentication (required if using username/password auth).
            api_key: The API key for authentication (required if using API key auth).

        Raises:
            typer.Exit: Validations error.

        """
        self.api_root: str = api_root.rstrip("/")
        self.username: str | None = username
        self.password: str | None = password
        self.api_key: str | None = api_key
        self.session: requests.Session = requests.Session()
        self.token: str | None = None

        if self._is_localhost():
            logger.info("Localhost deployment detected. TLS verification disabled.")
            self._disable_tls()

        if api_key is not None:
            if username is not None or password is not None:
                logger.error("Cannot use both API key and username/password")
                raise typer.Exit(1)

        elif username is None or password is None:
            logger.error("You must provide username and password or api key")
            raise typer.Exit(1)

    def _disable_tls(self) -> None:
        """Disables tls verification."""
        self.session.verify = False
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _is_localhost(self) -> bool:
        """Check if the api_root is localhost.

        Returns:
            True if the api_root is localhost, False otherwise.

        """
        hostname = urlparse(self.api_root).hostname
        local_hostnames = ["localhost", "127.0.0.1", "::1"]
        return hostname in local_hostnames

    def login(self) -> None:
        """Authenticate and store the session token or API key header."""
        if self.api_key is not None:
            self.session.headers.update({"AppKey": self.api_key})
            verify_url = f"{self.api_root}/api/external/v1/settings/GetSourceRepositorySettings"
            resp = self.session.get(verify_url)
            resp.raise_for_status()
        else:
            login_url = f"{self.api_root}/api/external/v1/accounts/Login?format=camel"
            login_payload = {"userName": self.username, "password": self.password}
            resp = self.session.post(login_url, json=login_payload)
            resp.raise_for_status()
            self.token = resp.json()["token"]
            self.session.headers.update({"Authorization": f"Bearer {self.token}"})

    def get_integration_details(
        self,
        zip_path: Path,
        *,
        is_staging: bool = False,
    ) -> dict[str, Any]:
        """Get integration details from a zipped package.

        Args:
            zip_path: Path to the zipped integration package.
            is_staging: Push to staging or not.

        Returns:
            dict: The integration details as returned by the backend.

        """
        details_url = f"{self.api_root}/api/external/v1/ide/GetPackageDetails?format=camel"
        if is_staging:
            details_url += "&isStaging=true"

        data = base64.b64encode(zip_path.read_bytes()).decode()
        details_payload = {"data": data}
        resp = self.session.post(details_url, json=details_payload)
        resp.raise_for_status()
        return resp.json()

    def upload_integration(
        self,
        zip_path: Path,
        integration_id: str,
        *,
        is_staging: bool = False,
    ) -> dict[str, Any]:
        """Upload a zipped integration package to the backend.

        Args:
            zip_path: Path to the zipped integration package.
            integration_id: The identifier of the integration.
            is_staging: Push to staging or not.

        Returns:
            dict: The backend response after uploading the integration.

        """
        if is_internal_integration_zip(zip_path):
            raise_internal_integration_error(integration_id, operation="push")

        upload_url = f"{self.api_root}/api/external/v1/ide/ImportPackage?format=camel"
        if is_staging:
            upload_url += "&isStaging=true"

        data = base64.b64encode(zip_path.read_bytes()).decode()
        upload_payload = {
            "data": data,
            "integrationIdentifier": integration_id,
            "isCustom": False,
        }
        resp = self.session.post(upload_url, json=upload_payload)
        resp.raise_for_status()
        return resp.json()

    def download_integration(self, integration_name: str, *, is_staging: bool = False) -> bytes:
        """Download an integration package from the SOAR backend.

        Args:
            integration_name: The name of the integration to download.
            is_staging: Download from staging if True.

        Returns:
            The integration package as raw ZIP bytes.

        """
        if self.is_internal_integration(integration_name, include_display_name=True):
            raise_internal_integration_error(integration_name, operation="pull")

        url: str = (
            f"{self.api_root}/api/external/v1/ide/ExportPackage/{integration_name}?format=camel"
        )
        if is_staging:
            url += "&isStaging=true"
        resp = self.session.get(url, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        if is_internal_integration_zip_bytes(resp.content):
            raise_internal_integration_error(integration_name, operation="pull")
        return resp.content

    def _paginate_1p_get_stream(  # ruff:ignore[complex-structure, too-many-arguments, too-many-branches, too-many-positional-arguments]
        self,
        url: str,
        params: dict[str, Any] | None = None,
        root_response_key: str = "items",
        page_size: int | None = None,
        token_param_key: str = "pageToken",  # ruff:ignore[hardcoded-password-default]
        token_response_key: str = "nextPageToken",  # ruff:ignore[hardcoded-password-default]
        max_pages: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Yield items across paginated requests without buffering entire datasets in memory.

        Args:
            url: The 1P endpoint URL.
            params: Optional query parameters for the request.
            root_response_key: The response JSON key containing the item list. Defaults to "items".
            page_size: Optional page size limit to request per page.
            token_param_key: Query parameter key used to pass the token. Defaults to "pageToken".
            token_response_key: Response key containing the next page token. Defaults to "nextPageToken".
            max_pages: Optional maximum number of pages to fetch before stopping.

        Yields:
            dict[str, Any]: Individual item records from each page.

        Raises:
            JSONDecodeError: If a response body cannot be decoded as JSON.

        """
        page_token: str | None = None
        seen_tokens: set[str] = set()
        pages_fetched = 0
        request_params: dict[str, Any] = dict(params) if params else {}
        if page_size is not None:
            request_params["pageSize"] = page_size

        while True:
            if max_pages is not None and pages_fetched >= max_pages:
                logger.debug("Reached max page limit of %d for URL: %s", max_pages, url)
                break
            if page_token:
                request_params[token_param_key] = page_token
            else:
                request_params.pop(token_param_key, None)

            resp = self.session.get(url, params=dict(request_params))
            if not resp.ok:
                logger.error(
                    "Request to '%s' failed: %d - %s",
                    url,
                    resp.status_code,
                    resp.text,
                )
            resp.raise_for_status()
            if resp.status_code == HTTPStatus.NO_CONTENT:
                break
            try:
                payload = resp.json()
            except requests.exceptions.JSONDecodeError:
                logger.exception("JSON Decode Error for '%s'. Response text: %s", url, resp.text)
                raise

            if not isinstance(payload, dict):
                logger.error("Expected dictionary response from '%s', got %s", url, type(payload))
                break

            items = payload.get(root_response_key, [])
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        yield item

            page_token = payload.get(token_response_key)
            pages_fetched += 1
            if not page_token:
                break
            if page_token in seen_tokens:
                logger.warning(
                    "Detected duplicate page token '%s' from URL '%s'. Breaking to prevent loop.",
                    page_token,
                    url,
                )
                break
            seen_tokens.add(page_token)

    def _paginate_1p_get(  # ruff:ignore[too-many-arguments, too-many-positional-arguments]
        self,
        url: str,
        params: dict[str, Any] | None = None,
        root_response_key: str = "items",
        page_size: int | None = None,
        token_param_key: str = "pageToken",  # ruff:ignore[hardcoded-password-default]
        token_response_key: str = "nextPageToken",  # ruff:ignore[hardcoded-password-default]
        max_pages: int | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch all items from a 1P API endpoint with pagination support.

        Args:
            url: The 1P endpoint URL.
            params: Optional query parameters for the request.
            root_response_key: The response JSON key containing the item list. Defaults to "items".
            page_size: Optional page size limit to request per page.
            token_param_key: Query parameter key used to pass the token. Defaults to "pageToken".
            token_response_key: Response key containing the next page token. Defaults to "nextPageToken".
            max_pages: Optional maximum number of pages to fetch before stopping.

        Returns:
            list[dict[str, Any]]: Aggregated list of items from all pages.

        """
        return list(
            self._paginate_1p_get_stream(
                url=url,
                params=params,
                root_response_key=root_response_key,
                page_size=page_size,
                token_param_key=token_param_key,
                token_response_key=token_response_key,
                max_pages=max_pages,
            )
        )

    def list_installed_integrations(self) -> list[dict[str, Any]]:
        """List all installed integrations on the SOAR platform.

        Returns:
            The list of installed integrations.

        """
        url: str = f"{self.api_root}/api/1p/external/v1/integrations"
        return self._paginate_1p_get(url, root_response_key="integrations")

    def get_internal_integration_identifiers(self, *, include_display_name: bool = False) -> frozenset[str]:
        """Return normalized identifiers of internally managed integrations on the SOAR platform.

        Args:
            include_display_name: Whether to also include integration display names.

        Returns:
            Frozenset of normalized internal integration identifiers.

        """
        try:
            installed: list[dict[str, Any]] = self.list_installed_integrations()
        except requests.RequestException as exc:
            logger.debug(
                "Could not fetch installed integrations to check internal status; "
                "falling back to package metadata checks: %s",
                exc,
            )
            return frozenset()
        return collect_internal_integration_identifiers(
            installed,
            include_display_name=include_display_name,
        )

    def list_integration_instances(self, integration_id: str = "-") -> list[dict[str, Any]]:
        """List integration instances for a given integration identifier or all integrations.

        Args:
            integration_id: The integration identifier, defaults to '-'.

        Returns:
            The list of integration instances.

        """
        url: str = f"{self.api_root}/api/1p/external/v1/integrations/{integration_id}/integrationInstances"
        return self._paginate_1p_get(url, root_response_key="integrationInstances")

    def upload_playbook(self, zip_path: Path) -> dict[str, Any]:
        """Upload a zipped playbook package to the backend.

        Args:
            zip_path: Path to the zipped integration package.

        Returns:
            dict: The backend response after uploading the playbook.

        """
        upload_url: str = f"{self.api_root}/api/external/v1/playbooks/ImportDefinitions?format=camel"
        data = base64.b64encode(zip_path.read_bytes()).decode()
        upload_payload = {"blob": data, "fileName": zip_path.name}
        resp = self.session.post(upload_url, json=upload_payload, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        return resp.json()

    def list_playbooks(self) -> list[dict[str, Any]]:
        """Get all installed playbook's meta-data from the SOAR platform.

        Returns:
            list: Contains all playbooks meta-data.

        """
        url: str = f"{self.api_root}/api/external/v1/playbooks/GetWorkflowMenuCardsWithEnvFilter?format=camel"
        resp = self.session.post(url, json=[1, 0], timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        return resp.json()

    def download_playbook(self, playbook_identifier: str) -> dict[str, Any]:
        """Download a playbook from the SOAR platform.

        Args:
            playbook_identifier: The identifier of the playbook to download.

        Returns:
            The response JSON containing playbook data.

        """
        url: str = f"{self.api_root}/api/external/v1/playbooks/ExportDefinitions?format=camel"
        payload = {"identifiers": [playbook_identifier]}

        resp = self.session.post(url, json=payload, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        return resp.json()

    def list_playbook_categories(self) -> list[dict[str, Any]]:
        """List all playbook categories (folders) from the SOAR platform.

        Returns:
            list[dict[str, Any]]: Playbook category objects.

        """
        url: str = f"{self.api_root}/api/external/v1/playbooks/GetWorkflowCategories?format=camel"
        resp = self.session.get(url, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        return resp.json()

    def create_playbook_category(self, name: str) -> dict[str, Any]:
        """Create a new playbook category (folder) on the SOAR platform.

        Args:
            name: The category display name.

        Returns:
            dict[str, Any]: The created category metadata.

        """
        url: str = (
            f"{self.api_root}/api/external/v1/playbooks/AddOrUpdatePlaybookCategory?format=camel"
        )
        payload: dict[str, Any] = {
            "id": 0,
            "name": name,
            "categoryState": 0,
            "isDefaultCategory": False,
            "type": 1,
        }
        resp = self.session.post(url, json=payload, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        return resp.json()

    def move_playbooks_to_category(self, category_id: int, identifiers: list[str]) -> None:
        """Move playbooks to a specific category ID on the SOAR platform.

        Args:
            category_id: Target category numeric ID.
            identifiers: Playbook identifiers to move.

        """
        if not identifiers:
            return
        url: str = (
            f"{self.api_root}/api/external/v1/playbooks/MoveDefinitionsToCategory?format=camel"
        )
        payload: dict[str, Any] = {"category": category_id, "identifiers": identifiers}
        resp = self.session.post(url, json=payload, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()

    def get_playbook_full_info(self, playbook_identifier: str) -> dict[str, Any]:
        """Fetch full workflow definition details by identifier.

        Args:
            playbook_identifier: Playbook or block UUID.

        Returns:
            dict[str, Any]: Full workflow definition object.

        """
        url: str = (
            f"{self.api_root}/api/external/v1/playbooks/"
            f"GetWorkflowFullInfoByIdentifier/{playbook_identifier}?format=camel"
        )
        resp = self.session.get(url, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        return resp.json()

    def save_playbook_definition(self, workflow_definition: dict[str, Any]) -> dict[str, Any]:
        """Save or update a workflow definition in place.

        Args:
            workflow_definition: Full workflow definition object.

        Returns:
            dict[str, Any]: Saved workflow definition object.

        """
        url: str = (
            f"{self.api_root}/api/external/v1/playbooks/SaveWorkflowDefinitions?format=camel"
        )
        resp = self.session.post(url, json=workflow_definition, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        return resp.json()

    def delete_playbooks(self, identifiers: list[str]) -> None:
        """Delete one or more playbooks or blocks by identifier.

        Args:
            identifiers: Playbook or block UUIDs to delete.

        """
        if not identifiers:
            return
        url: str = f"{self.api_root}/api/external/v1/playbooks/DeleteWorkflows?format=camel"
        resp = self.session.post(url, json={"identifiers": identifiers}, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        raise_for_failed_delete_response(resp)

    def list_views(self) -> list[dict[str, Any]]:
        """Get all installed view templates (cards) from the SOAR platform.

        Returns:
            list: Contains all view templates.

        """
        url: str = f"{self.api_root}/api/external/v1/case-overview/GetOverviewTemplateCards"
        resp = self.session.get(url)
        resp.raise_for_status()
        return resp.json()

    def download_view(self, template_identifier: str) -> dict[str, Any]:
        """Download the full details of a view template by its identifier.

        Args:
            template_identifier: The identifier of the view template to download.

        Returns:
            dict: The response JSON containing the view template data.

        """
        url: str = f"{self.api_root}/api/external/v1/case-overview/GetFullOverviewTemplateDetails/{template_identifier}"
        resp = self.session.get(url)
        resp.raise_for_status()
        return resp.json()

    def upload_view(self, view_data: dict[str, Any]) -> dict[str, Any]:
        """Upload/Save a view template to the SOAR platform.

        Args:
            view_data: The built view template data (OverviewTemplate and Roles).

        Returns:
            dict: The backend response after saving the view template.

        """
        url: str = f"{self.api_root}/api/external/v1/case-overview/SaveOverviewTemplate"
        resp = self.session.post(url, json=view_data)
        if not resp.ok:
            logger.error("SaveOverviewTemplate failed with status %s. Response: %s", resp.status_code, resp.text)
        resp.raise_for_status()
        return resp.json()

    def list_custom_fields(self) -> list[dict[str, Any]]:
        """List all custom fields from the SOAR platform.

        Returns:
            list[dict[str, Any]]: The list of custom fields.

        """
        url: str = f"{self.api_root}/api/1p/external/v1/customFields"
        return self._paginate_1p_get(url, root_response_key="customFields")

    def download_custom_field(self, field_id: int) -> dict[str, Any]:
        """Download a custom field by ID from the SOAR platform.

        Args:
            field_id: The ID of the custom field.

        Returns:
            The custom field details.

        """
        url: str = f"{self.api_root}/api/1p/external/v1/customFields/{field_id}"
        resp = self.session.get(url)
        resp.raise_for_status()
        return resp.json()

    def create_custom_field(self, data: dict[str, Any]) -> dict[str, Any]:
        """Create a new custom field on the SOAR platform.

        Args:
            data: The custom field data.

        Returns:
            The created custom field details.

        """
        url: str = f"{self.api_root}/api/1p/external/v1/customFields"
        resp = self.session.post(url, json=data)
        resp.raise_for_status()
        return resp.json()

    def update_custom_field(self, field_id: int, data: dict[str, Any]) -> dict[str, Any]:
        """Update an existing custom field on the SOAR platform.

        Args:
            field_id: The ID of the custom field.
            data: The custom field data.

        Returns:
            The updated custom field details.

        """
        url: str = f"{self.api_root}/api/1p/external/v1/customFields/{field_id}"
        resp = self.session.patch(url, json=data)
        resp.raise_for_status()
        return resp.json()

    def list_alert_grouping_rules(self) -> list[dict[str, Any]]:
        """List all alert grouping rules from the SOAR platform.

        Returns:
            The list of alert grouping rules.

        """
        url: str = f"{self.api_root}/api/1p/external/v1/system/settings/alert-grouping-rules"
        return self._paginate_1p_get(url, root_response_key="alertGroupingRules")

    def create_alert_grouping_rule(self, data: dict[str, Any]) -> dict[str, Any]:
        """Create a new alert grouping rule on the SOAR platform.

        Args:
            data: The alert grouping rule data.

        Returns:
            The created alert grouping rule details.

        """
        url: str = f"{self.api_root}/api/1p/external/v1/system/settings/alert-grouping-rules"
        resp = self.session.post(url, json=data)
        resp.raise_for_status()
        return resp.json()

    def update_alert_grouping_rule(self, rule_id: int, data: dict[str, Any]) -> dict[str, Any]:
        """Update an existing alert grouping rule on the SOAR platform.

        Args:
            rule_id: The ID of the alert grouping rule.
            data: The alert grouping rule data.

        Returns:
            The updated alert grouping rule details.

        """
        url: str = f"{self.api_root}/api/1p/external/v1/system/settings/alert-grouping-rules/{rule_id}"
        resp = self.session.patch(url, json=data)
        resp.raise_for_status()
        return resp.json()
