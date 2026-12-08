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
import dataclasses
import logging
from http import HTTPStatus
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import requests
import typer
import urllib3

from mp.dev_env.errors import (
    ActionNotFoundError,
    CaseNotFoundError,
    raise_for_api_status,
    translate_execution_errors,
    translate_http_errors,
)
from mp.dev_env.interfaces import DEFAULT_CASES_LIMIT, DevEnvClient
from mp.dev_env.models import (
    ASYNC_POLLING_INTERVAL_SECONDS,
    CASES_ORDER_BY,
    DEFAULT_SCOPE,
    LEGACY_LOOKUP_HTTP_TIMEOUT,
    LEGACY_UPLOAD_HTTP_TIMEOUT,
    LOOKUP_TIMEOUT,
    MIN_ASYNC_TOTAL_TIMEOUT_SECONDS,
    PING_HTTP_TIMEOUT,
    PING_READ_TIMEOUT,
    PING_RETRY_HINT,
    ActionExecutionResult,
    ActionPayload,
    CaseDetails,
    CaseSummary,
    DeployedActionSummary,
    IdeActionTestRequest,
    InstalledIntegrationInfo,
    IntegrationInstanceInfo,
    LiveActionSnapshot,
    LiveCaseActionRequest,
    PingExecutionResult,
    action_payload_from_json,
    action_summary_from_json,
    case_details_from_json,
    case_summary_from_json,
    cases_filter,
    execution_http_timeout,
    find_staging_identifier,
    ide_action_result,
    instance_from_json,
    live_action_result,
    live_snapshot_from_json,
    manual_action_body,
    resource_id,
    wait_for_live_action,
)
from mp.dev_env.param_types import LEGACY_IDE_STRING_PARAM_TYPE, from_legacy_param_type, to_legacy_ide_param_type

logger: logging.Logger = logging.getLogger(__name__)


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from mp.dev_env.models import HttpTimeout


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
            resp = self.session.get(verify_url, timeout=LEGACY_LOOKUP_HTTP_TIMEOUT)
            resp.raise_for_status()
        else:
            login_url = f"{self.api_root}/api/external/v1/accounts/Login?format=camel"
            login_payload = {"userName": self.username, "password": self.password}
            resp = self.session.post(login_url, json=login_payload, timeout=LEGACY_LOOKUP_HTTP_TIMEOUT)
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
        resp = self.session.post(details_url, json=details_payload, timeout=LEGACY_LOOKUP_HTTP_TIMEOUT)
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
        upload_url = f"{self.api_root}/api/external/v1/ide/ImportPackage?format=camel"
        if is_staging:
            upload_url += "&isStaging=true"

        data = base64.b64encode(zip_path.read_bytes()).decode()
        upload_payload = {
            "data": data,
            "integrationIdentifier": integration_id,
            "isCustom": False,
        }
        resp = self.session.post(upload_url, json=upload_payload, timeout=LEGACY_UPLOAD_HTTP_TIMEOUT)
        resp.raise_for_status()
        return resp.json()

    def download_integration(self, integration_name: str) -> bytes:
        """Download an integration package from the SOAR backend.

        Args:
            integration_name: The name of the integration to download.

        Returns:
            The integration package as raw ZIP bytes.

        """
        url: str = f"{self.api_root}/api/external/v1/ide/ExportPackage/{integration_name}?format=camel"
        resp = self.session.get(url)
        resp.raise_for_status()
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
        timeout: int | None = None,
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
            timeout: Optional per-request timeout in seconds.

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
        request_kwargs: dict[str, Any] = {} if timeout is None else {"timeout": timeout}

        while True:
            if max_pages is not None and pages_fetched >= max_pages:
                logger.debug("Reached max page limit of %d for URL: %s", max_pages, url)
                break
            if page_token:
                request_params[token_param_key] = page_token
            else:
                request_params.pop(token_param_key, None)

            resp = self.session.get(url, params=dict(request_params), **request_kwargs)
            if resp.status_code == HTTPStatus.NOT_FOUND:
                logger.debug("Request to '%s' returned HTTP 404.", url, extra={"markup": False})
            elif not resp.ok:
                logger.error(
                    "Request to '%s' failed: %d - %s",
                    url,
                    resp.status_code,
                    resp.text,
                    extra={"markup": False},
                )
            resp.raise_for_status()
            if resp.status_code == HTTPStatus.NO_CONTENT:
                break
            try:
                payload = resp.json()
            except requests.exceptions.JSONDecodeError:
                logger.exception(
                    "JSON Decode Error for '%s'. Response text: %s", url, resp.text, extra={"markup": False}
                )
                raise

            if not isinstance(payload, dict):
                logger.error(
                    "Expected dictionary response from '%s', got %s", url, type(payload), extra={"markup": False}
                )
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
                    extra={"markup": False},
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
        timeout: int | None = None,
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
            timeout: Optional per-request timeout in seconds.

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
                timeout=timeout,
            )
        )

    def list_installed_integrations(self) -> list[dict[str, Any]]:
        """List all installed integrations on the SOAR platform.

        Returns:
            The list of installed integrations.

        """
        url: str = f"{self.api_root}/api/1p/external/v1/integrations"
        return self._paginate_1p_get(url, root_response_key="integrations")

    def list_integration_instances(self, integration_id: str = "$all") -> list[dict[str, Any]]:
        """List integration instances for a given integration identifier or all integrations.

        Args:
            integration_id: The integration identifier, defaults to '$all'.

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
        resp = self.session.post(upload_url, json=upload_payload)
        resp.raise_for_status()
        return resp.json()

    def list_playbooks(self) -> list[dict[str, Any]]:
        """Get all installed playbook's meta-data from the SOAR platform.

        Returns:
            list: Contains all playbooks meta-data.

        """
        url: str = f"{self.api_root}/api/external/v1/playbooks/GetWorkflowMenuCardsWithEnvFilter?format=camel"
        resp = self.session.post(url, json=[1, 0])
        resp.raise_for_status()
        return resp.json()

    def download_playbook(
        self,
        playbook_identifier: str,
    ) -> dict[str, Any]:
        """Download a playbook from the SOAR platform.

        Args:
            playbook_identifier: The identifier of the playbook to download.

        Returns:
            The response JSON containing playbook data.

        """
        url: str = f"{self.api_root}/api/external/v1/playbooks/ExportDefinitions?format=camel"
        payload = {"identifiers": [playbook_identifier]}

        resp = self.session.post(url, json=payload)
        resp.raise_for_status()
        return resp.json()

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

    def _url(self, path: str) -> str:
        return f"{self.api_root}/{path.lstrip('/')}"

    def _list_or_raise(self, operation: str, url: str, **kwargs: Any) -> list[dict[str, Any]]:  # ruff:ignore[any-type]
        with translate_http_errors(operation):
            return self._paginate_1p_get(url, timeout=LOOKUP_TIMEOUT, **kwargs)

    def _integration_url(self, prod_id: str, suffix: str = "", *, is_staging: bool) -> str:
        target_id: str = self.target_integration_id(prod_id, is_staging=is_staging)
        return self._url(f"api/1p/external/v1/integrations/{target_id}{suffix}")

    def get_installed_integrations(self) -> list[InstalledIntegrationInfo]:
        """List installed integrations, including Staging copies.

        Returns:
            The installed integrations.

        """
        items: list[dict[str, Any]] = self._list_or_raise(
            "List integrations", self._url("api/1p/external/v1/integrations"), root_response_key="integrations"
        )
        installed: list[InstalledIntegrationInfo] = [
            InstalledIntegrationInfo(
                identifier=str(item.get("identifier") or resource_id(item)),
                display_name=str(item.get("displayName") or item.get("identifier") or ""),
                is_staging=bool(item.get("staging")),
                production_identifier=item.get("productionIdentifier"),
            )
            for item in items
        ]
        self.remember_staging_identifiers(installed)
        return installed

    def resolve_staging_identifier(self, prod_id: str) -> str:
        """Return the `<Id>__<Guid>` identifier of the Staging copy via the IDE item cards.

        Args:
            prod_id: The Production integration identifier.

        Returns:
            The Staging copy identifier (raises `StagingNotFoundError` when absent).

        """
        with translate_http_errors("List IDE item cards"):
            resp: requests.Response = self.session.get(
                self._url("api/external/v1/ide/GetIdeItemCards?format=camel"), timeout=LOOKUP_TIMEOUT
            )
        raise_for_api_status(resp, "List IDE item cards")
        cards: list[Any] = resp.json() or []
        integrations: list[InstalledIntegrationInfo] = [
            InstalledIntegrationInfo(
                identifier=str(card.get("identifier") or ""),
                display_name=str(card.get("identifier") or ""),
                is_staging=bool(card.get("productionIntegrationIdentifier")),
                production_identifier=card.get("productionIntegrationIdentifier"),
            )
            for card in cards
            if isinstance(card, dict)
        ]
        return find_staging_identifier(prod_id, integrations)

    def get_integration_instances(self, prod_id: str, *, is_staging: bool) -> list[IntegrationInstanceInfo]:
        """List the instances of the Production or Staging copy of an integration.

        Args:
            prod_id: The Production integration identifier.
            is_staging: Whether to read the Staging copy.

        Returns:
            The integration instances.

        """
        items: list[dict[str, Any]] = self._list_or_raise(
            "List integration instances",
            self._integration_url(prod_id, "/integrationInstances", is_staging=is_staging),
            root_response_key="integrationInstances",
        )
        return [instance_from_json(item) for item in items]

    def list_deployed_actions(self, prod_id: str, *, is_staging: bool) -> list[DeployedActionSummary]:
        """List the actions deployed in the Production or Staging copy of an integration.

        Args:
            prod_id: The Production integration identifier.
            is_staging: Whether to read the Staging copy.

        Returns:
            The deployed action summaries.

        """
        items: list[dict[str, Any]] = self._list_or_raise(
            "List deployed actions",
            self._integration_url(prod_id, "/actions", is_staging=is_staging),
            root_response_key="actions",
        )
        return [action_summary_from_json(item) for item in items]

    def get_deployed_action(self, prod_id: str, action_id: str, *, is_staging: bool) -> ActionPayload:
        """Fetch the full script and parameter definitions of a deployed action.

        Args:
            prod_id: The Production integration identifier.
            action_id: The numeric action id from `list_deployed_actions`.
            is_staging: Whether to read the Staging copy.

        Returns:
            The deployed action payload.

        Raises:
            ActionNotFoundError: If the action does not exist.

        """
        msg: str = f"Action {action_id} was not found in integration {prod_id}."
        with translate_http_errors("Get deployed action"):
            resp: requests.Response = self.session.get(
                self._integration_url(prod_id, f"/actions/{action_id}", is_staging=is_staging), timeout=LOOKUP_TIMEOUT
            )
        raise_for_api_status(resp, "Get deployed action", not_found=ActionNotFoundError(msg))
        if resp.status_code == HTTPStatus.NO_CONTENT:
            raise ActionNotFoundError(msg)
        return action_payload_from_json(resp.json(), param_type_parser=from_legacy_param_type)

    def execute_ping(self, prod_id: str, instance_id: str, *, is_staging: bool) -> PingExecutionResult:
        """Run the connectivity test of an integration instance.

        Args:
            prod_id: The Production integration identifier.
            instance_id: The instance GUID.
            is_staging: Whether the instance belongs to the Staging copy.

        Returns:
            Whether the test succeeded and the platform message.

        """
        url: str = self._integration_url(
            prod_id, f"/integrationInstances/{instance_id}:executeTest", is_staging=is_staging
        )
        with translate_execution_errors(
            "Execute instance test",
            timeout_seconds=PING_READ_TIMEOUT,
            gateway_deadline=None,
            retry_hint=PING_RETRY_HINT,
        ):
            resp: requests.Response = self.session.post(url, timeout=PING_HTTP_TIMEOUT)
            raise_for_api_status(resp, "Execute instance test")
        body: dict[str, Any] = resp.json() or {}
        return PingExecutionResult(successful=bool(body.get("successful")), message=str(body.get("message") or ""))

    def list_cases(self, *, include_real_cases: bool, limit: int = DEFAULT_CASES_LIMIT) -> list[CaseSummary]:
        """List open cases, newest first.

        Args:
            include_real_cases: Whether to include non-`TEST` cases.
            limit: The maximum number of cases to return.

        Returns:
            The open cases.

        """
        items: list[dict[str, Any]] = self._list_or_raise(
            "List cases",
            self._url("api/1p/external/v1/cases"),
            params={"filter": cases_filter(include_real_cases=include_real_cases), "orderBy": CASES_ORDER_BY},
            root_response_key="cases",
            page_size=limit,
            max_pages=1,
        )
        return [case_summary_from_json(item) for item in items[:limit]]

    def get_case(self, case_id: int, *, include_alerts: bool = False) -> CaseDetails:
        """Fetch a case, and its alerts only when asked (live-case runs need them).

        Args:
            case_id: The numeric case id.
            include_alerts: Whether to also list the case alerts.

        Returns:
            The case, with its alerts when `include_alerts` is set.

        Raises:
            CaseNotFoundError: If the case does not exist.

        """
        msg: str = f"Case {case_id} was not found."
        url: str = self._url(f"api/1p/external/v1/cases/{case_id}")
        with translate_http_errors("Get case"):
            resp: requests.Response = self.session.get(url, timeout=LOOKUP_TIMEOUT)
        raise_for_api_status(resp, "Get case", not_found=CaseNotFoundError(msg))
        if resp.status_code == HTTPStatus.NO_CONTENT:
            raise CaseNotFoundError(msg)
        alerts: list[dict[str, Any]] = []
        if include_alerts:
            alerts = self._list_or_raise("List case alerts", f"{url}/caseAlerts", root_response_key="caseAlerts")
        return case_details_from_json(resp.json() or {}, alerts, fallback_case_id=case_id)

    def execute_ide_action_test(self, request: IdeActionTestRequest) -> ActionExecutionResult:
        """Run an action through the Legacy IDE test runner against a test case.

        Args:
            request: The action, instance, and test case to run.

        Returns:
            The normalized execution result.

        """
        action: ActionPayload = request.action
        target_id: str = self.target_integration_id(request.prod_id, is_staging=request.is_staging)
        body: dict[str, Any] = {
            "actionTestScope": DEFAULT_SCOPE,
            "actionTestCaseId": request.case_id,
            "integrationInstanceId": request.instance_id,
            "ideItem": {
                "type": IDE_ITEM_TYPE_ACTION,
                "name": action.display_name,
                "integration": target_id,
                "script": action.script,
                "isEnabled": True,
                "parameters": _ide_item_parameters(action),
            },
        }
        with translate_execution_errors(
            "Execute IDE test",
            timeout_seconds=action.timeout_seconds,
            gateway_deadline=self.sync_http_deadline_seconds,
        ):
            resp: requests.Response = self.session.post(
                self._url("api/external/v1/ide/TestItem?format=camel"),
                json=body,
                timeout=execution_http_timeout(action.timeout_seconds),
            )
            raise_for_api_status(resp, "Execute IDE test")
        result: dict[str, Any] = resp.json() or {}
        execution: ActionExecutionResult = ide_action_result(
            output=result.get("output"),
            debug_output=result.get("debugOutput"),
            result_json=result.get("resultObjectJson"),
            result_name=result.get("resultName") or action.script_result_name,
            result_value=None if result.get("resultValue") is None else str(result.get("resultValue")),
        )
        if execution.status == "success" and str(result.get("output") or "").startswith(IDE_TESTING_FAILED_PREFIX):
            return dataclasses.replace(
                execution, status="error", error_message="The IDE test runner failed; see debug_output."
            )
        return execution

    def execute_live_case_action(self, request: LiveCaseActionRequest) -> ActionExecutionResult:
        """Run an action as a manual action on a case alert and poll until it finishes.

        Args:
            request: The action, instance, case, and alert to run.

        Returns:
            The normalized execution result.

        """
        with translate_execution_errors(
            "Execute manual action",
            timeout_seconds=request.timeout_seconds,
            gateway_deadline=None,
            live_case_dispatch=True,
        ):
            resp: requests.Response = self.session.post(
                self._url("api/external/v1/cases/ExecuteManualAction?format=camel"),
                json=manual_action_body(request),
                timeout=execution_http_timeout(request.timeout_seconds),
            )
            raise_for_api_status(resp, "Execute manual action")
        initial: LiveActionSnapshot = live_snapshot_from_json(resp.json() or {})

        def _fetch(result_id: str, timeout: HttpTimeout) -> LiveActionSnapshot:
            with translate_http_errors("Get manual action result"):
                poll: requests.Response = self.session.get(
                    self._url(f"api/external/v1/cases/GetActionResultById/{result_id}?format=camel"),
                    timeout=timeout,
                )
            raise_for_api_status(poll, "Get manual action result")
            return live_snapshot_from_json(poll.json() or {})

        snapshot, timed_out = wait_for_live_action(
            initial,
            _fetch,
            timeout_seconds=request.timeout_seconds,
            poll_interval_seconds=request.poll_interval_seconds,
        )
        return live_action_result(
            snapshot,
            timed_out=timed_out,
            timeout_seconds=request.timeout_seconds,
            result_name=request.action.script_result_name,
        )


IDE_ITEM_TYPE_ACTION: int = 1
IDE_PARAM_MODE_FRAMEWORK: int = 0
IDE_PARAM_MODE_SCRIPT: int = 1
IDE_TESTING_FAILED_PREFIX: str = "Testing failed"
IDE_POLLING_TIMEOUT_PARAM_TYPE: int = 17


def _ide_item_parameters(action: ActionPayload) -> list[dict[str, Any]]:
    """Build Legacy IDE item parameters: script params plus required framework params.

    Args:
        action: The action payload.

    Returns:
        The `ideItem.parameters` list.

    """
    script_params: list[dict[str, Any]] = [
        {
            "name": param.name,
            "defaultValue": action.parameter_values.get(param.name, param.default_value or ""),
            "type": to_legacy_ide_param_type(param.param_type),
            "mode": IDE_PARAM_MODE_SCRIPT,
            "isMandatory": param.mandatory,
            "description": param.description or param.name,
            "optionalValues": list(param.optional_values),
        }
        for param in action.parameters
    ]
    framework: list[tuple[str, str, int]] = [
        ("Output Name", action.script_result_name, LEGACY_IDE_STRING_PARAM_TYPE),
        ("Polling Timeout", str(action.timeout_seconds), IDE_POLLING_TIMEOUT_PARAM_TYPE),
    ]
    if action.is_async:
        framework.extend([
            ("Async Polling Interval", str(ASYNC_POLLING_INTERVAL_SECONDS), LEGACY_IDE_STRING_PARAM_TYPE),
            (
                "Async Action Timeout",
                str(max(action.timeout_seconds, MIN_ASYNC_TOTAL_TIMEOUT_SECONDS)),
                LEGACY_IDE_STRING_PARAM_TYPE,
            ),
        ])
    framework_params: list[dict[str, Any]] = [
        {"name": name, "defaultValue": value, "type": param_type, "mode": IDE_PARAM_MODE_FRAMEWORK, "isMandatory": True}
        for name, value, param_type in framework
    ]
    return script_params + framework_params
