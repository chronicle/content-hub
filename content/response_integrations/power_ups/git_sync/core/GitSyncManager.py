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

import re
import tempfile
import uuid
from TIPCommon.types import SingleJson
from TIPCommon.utils import platform_supports_1p_api
from TIPCommon.rest.soar_api import install_integration
from typing import Any, TYPE_CHECKING

from jinja2 import Template

from .cache import Cache, Context, get_context_factory
from .constants import (
    ALL_ENVIRONMENTS_IDENTIFIER,
    COMMIT_AUTHOR_REGEX,
    DEFAULT_AUTHOR,
    DEFAULT_USERNAME,
    IGNORED_INTEGRATIONS,
    INTEGRATION_NAME,
    ROOT_README,
    ScriptType,
    WorkflowTypes,
)
from .definitions import (
    Connector,
    File,
    Integration,
    Job,
    Mapping,
    Workflow,
    _determine_card_name,
    _determine_card_type,
)
from .GitContentManager import GitContentManager
from .GitManager import Git
from .SiemplifyApiClient import SiemplifyApiClient

if TYPE_CHECKING:
    from soar_sdk.SiemplifyAction import SiemplifyAction
    from soar_sdk.SiemplifyJob import SiemplifyJob
    from soar_sdk.SiemplifyLogger import SiemplifyLogger
    from TIPCommon.types import ChronicleSOAR


class MergeConflictError(Exception):
    """A merge conflict was discovered."""


class GitSyncManager:
    """GitSync main interface.

    This class holds and orchestrates all GitSync components.

    Attributes:
        git_client: A Git instance for handling all git operations
        api: A SiemplifyApiClient instance for communicating with Siemplify
        content: A GitContentManager instance for reading or writing objects from the repository to
        define structure
        logger: A logger instance

    """

    def __init__(
        self,
        siemplify: SiemplifyAction | SiemplifyJob,
        repo_url: str,
        branch: str,
        git_password: str,
        git_username: str = "None",
        git_author: str = DEFAULT_AUTHOR,
        smp_credentials: dict = None,
        smp_verify: bool = True,
        git_verify: bool = True,
        git_server_fingerprint: str = '',
    ):
        self.logger = siemplify.LOGGER
        self._siemplify = siemplify
        self._cache = {}
        self._wd = tempfile.TemporaryDirectory(
            dir=siemplify.RUN_FOLDER, ignore_cleanup_errors=True
        )
        self.api = SiemplifyApiClient(
            siemplify.API_ROOT,
            siemplify.api_key,
            smp_credentials.get("username") if smp_credentials else None,
            smp_credentials.get("password") if smp_credentials else None,
            smp_verify,
            siemplify_soar=siemplify,
        )
        self.git_server_fingerprint = git_server_fingerprint
        self.git_client = Git(
            repo_url,
            branch,
            self._wd.name,
            git_password,
            git_username,
            git_author,
            git_verify,
            self.logger,
            git_server_fingerprint=git_server_fingerprint,
        )
        self.content = GitContentManager(self.git_client, self.api)

    def __del__(self):
        try:
            if getattr(self, "logger", None):
                self.logger.info("Cleaning up")
        except Exception:
            pass
        try:
            git_client = getattr(self, "git_client", None)
            if git_client is not None:
                git_client.cleanup()
        except Exception:
            pass
        try:
            _wd = getattr(self, "_wd", None)
            if _wd is not None:
                _wd.cleanup()
        except Exception:
            pass

    @classmethod
    def from_siemplify_object(
        cls,
        siemplify: SiemplifyAction | SiemplifyJob,
    ) -> GitSyncManager:
        """Init an instance using the siemplify job object

        Args:
            siemplify: SiemplifyJob instance

        Returns: A GitSyncManager instance

        """

        def get_conf_param(name, **kwargs):
            return siemplify.extract_configuration_param(
                INTEGRATION_NAME,
                name,
                **kwargs,
            )

        siemplify.LOGGER.info("================= Param Init =================")
        repo_url = siemplify.extract_job_param("Repo URL", print_value=True)
        if not repo_url:
            repo_url = get_conf_param("Repo URL", print_value=True)

        branch = siemplify.extract_job_param("Branch", print_value=True)
        if not branch:
            branch = get_conf_param("Branch", print_value=True)

        git_server_fingerprint = siemplify.extract_job_param(
            "Git Server Fingerprint", print_value=True
        )
        if not git_server_fingerprint:
            git_server_fingerprint = get_conf_param(
                "Git Server Fingerprint", print_value=True
            )

        git_author = siemplify.extract_job_param("Commit Author", print_value=True)
        if not git_author:
            git_author = get_conf_param(
                "Commit Author",
                print_value=True,
                default_value=DEFAULT_AUTHOR,
            )

        if not re.fullmatch(COMMIT_AUTHOR_REGEX, git_author):
            raise Exception(
                "Commit Author parameter must be in the following format: Name <example@gmail.com>",
            )
        smp_credentials = {}
        smp_credentials["username"] = get_conf_param("SOAR Username", print_value=True)
        smp_credentials["password"] = get_conf_param("SOAR Password")
        git_password = get_conf_param("Git Password/Token/SSH Key")
        git_username = get_conf_param(
            "Git Username",
            print_value=True,
            default_value=DEFAULT_USERNAME,
        )
        smp_verify = get_conf_param(
            "Siemplify Verify SSL",
            print_value=True,
            input_type=bool,
        )
        git_verify = get_conf_param("Git Verify SSL", print_value=True, input_type=bool)
        return cls(
            siemplify,
            repo_url,
            branch,
            git_password,
            git_username,
            git_author,
            smp_credentials,
            smp_verify,
            git_verify,
            git_server_fingerprint,
        )

    def install_integration(self, integration: Integration) -> None:
        """Install or update a custom or commercial integration.

        There are two different flows to install an integration,
        If the integration is custom, the entire zip (ide/exportPackage) is used when pushing, so we
        import it as a zip file (ide/importPackage)
        if the integration is commercial, only custom items are pushed, that means we iterate the
        items, install new items and update existing ones.

        Args:
            integration: An Integration object instance to install

        """
        if integration.identifier in IGNORED_INTEGRATIONS:
            return
        self.logger.info(f"Installing {integration.identifier}")
        if integration.isCustom:
            self.logger.info(
                f"{integration.identifier} is a custom integration - importing as zip",
            )
            zip_content = (
                integration.get_zip_binary()
                if platform_supports_1p_api()
                else integration.get_zip_as_base64()
            )
            self.api.import_package(
                integration.identifier,
                zip_content,
                integration.staging,
            )
        else:
            self.logger.info(
                f"{integration.identifier} is a commercial integration - Checking installation",
            )
            if not self._is_integration_installed(integration.identifier):
                self.logger.info(
                    f"{integration.identifier} is not installed - installing from the marketplace",
                )
                if not self.install_marketplace_integration(
                    integration.identifier, fallback_version=integration.version
                ):
                    self.logger.warn(
                        f"Couldn't install integration {integration.identifier} "
                        "from the marketplace",
                    )
                    return
            response = self.api.get_ide_cards(integration.identifier)
            integration_cards = []
            if isinstance(response, dict) and "cards" in response:
                integration_cards = response.get("cards", [])
            elif isinstance(response, list):
                integration_cards = response
            else:
                self.logger.warning(
                    "Unexpected response format from get_ide_cards "
                    f"for integration '{integration.identifier}'. "
                    f"Expected dict or list, but got {type(response).__name__}."
                )

            if (
                integration_cards
                and isinstance(integration_cards, list)
                and isinstance(integration_cards[0], dict)
                and "cards" in integration_cards[0]
            ):
                matched = next(
                    (
                        x
                        for x in integration_cards
                        if x.get("identifier") == integration.identifier
                    ),
                    integration_cards[0],
                )
                integration_cards = matched.get("cards", [])

            for script in integration.get_all_items():
                script_name = script.get("name") or script.get("Name")
                raw_type = script.get("type") if script.get("type") is not None else script.get("Type")
                if raw_type is None:
                    continue
                if isinstance(raw_type, ScriptType):
                    type_val = raw_type.value
                    type_enum = raw_type
                else:
                    try:
                        type_val = int(raw_type)
                        type_enum = ScriptType(type_val)
                    except (ValueError, TypeError):
                        self.logger.warning(f"Invalid script type: {raw_type}")
                        continue

                item_card = next(
                    (
                        x
                        for x in integration_cards
                        if (
                            x.get("name") == script_name
                            or x.get("displayName") == script_name
                            or x.get("DisplayName") == script_name
                            or _determine_card_name(x) == script_name
                        )
                        and (
                            x.get("type") == type_val
                            or _determine_card_type(x) == type_val
                        )
                    ),
                    None,
                )
                if item_card:
                    card_id = item_card.get("id")
                    if card_id is None and item_card.get("name"):
                        raw_id = str(item_card.get("name")).split("/")[-1]
                        if raw_id.isdigit():
                            card_id = int(raw_id)
                    script["id"] = card_id
                    self.logger.info(
                        f"Updating {integration.identifier} - {script_name}",
                    )
                else:
                    self.logger.info(
                        f"Adding {integration.identifier} - {script_name}",
                    )
                script["name"] = script_name
                script["type"] = type_val
                script["integrationIdentifier"] = integration.identifier
                script["script"] = integration.get_script(
                    script_name,
                    type_enum,
                )
                self.api.update_ide_item(script)

    def install_connector(self, connector: Connector) -> None:
        """Installs or update a connector instance

        If the integration of the connector doesn't exist, will attempt to install it from the
        marketplace or from the git repository,
        If the connector instance integration version doesn't match the installed integration,
        the update button on the connector will forcibly activate to update the definition

        Args:
            connector: A Connector object instance to install

        """
        if not self._is_integration_installed(connector.integration):
            self.logger.info(
                f"Connector {connector.name} integration ({connector.integration}) not installed",
            )
            # Integration is not installed - try installing from repo,
            # and if not install from the marketplace
            integration = self.content.get_integration(connector.integration)
            if integration and integration.isCustom:
                self.logger.info("Custom integration found in repo, installing")
                # Integration found in repo
                self.install_integration(integration)
            else:
                # Try installing integration from marketplace
                self.logger.info(
                    "Trying to install connector integration from the marketplace",
                )
                if not self.install_marketplace_integration(connector.integration):
                    raise Exception(
                        f"Error installing connector {connector.name} - missing integration",
                    )
                self.logger.info(
                    "Connector integration successfully installed from the marketplace",
                )
        installed_version = self.get_installed_integration_version(
            connector.integration
        )
        if connector.integration_version != installed_version:
            self.logger.warn(
                "Installed integration version doesn't match the connector integration version. "
                "Please upgrade the connector.",
            )
            connector.raw_data["isUpdateAvailable"] = True
        if connector.environment not in self.api.get_environment_names(self._siemplify):
            self.logger.warn(
                f"Connector is set to non-existing environment {connector.environment}. "
                f"Using Default Environment instead",
            )

        existing_connectors = self.api.get_connectors(chronicle_soar=self._siemplify)
        connector_definition_id = None
        if platform_supports_1p_api():
            try:
                integration_connectors = self.api.get_integration_connectors(
                    self._siemplify, connector.integration
                )
                connector_def = next(
                    (
                        x
                        for x in integration_connectors
                        if x.get("displayName")
                        == connector.raw_data.get("connectorDefinitionName")
                        or x.get("displayName") == connector.name
                    ),
                    None,
                )
                if connector_def:
                    connector_definition_id = str(connector_def.get("id"))
            except Exception as e:
                self.logger.warn(
                    f"Failed to retrieve connector definition for {connector.name}: {e}"
                )

            existing_connector = next(
                (
                    c
                    for c in existing_connectors
                    if (
                        c.get("identifier") == connector.raw_data.get("identifier")
                        or c.get("displayName") == connector.name
                    )
                    and c.get("environment") == connector.environment
                ),
                None,
            )

            if existing_connector:
                self.logger.info(f"Updating {connector.name}")
                self.api.update_existing_connector(
                    connector.raw_data, existing_connector
                )
            else:
                self.logger.info(f"Installing {connector.name}")
                self.api.update_connector(
                    connector.raw_data, connector_definition_id=connector_definition_id
                )
        else:
            self.api.update_connector(connector.raw_data)

    def install_mappings(self, mappings: Mapping) -> None:  # mp
        """Install or update mappings definitions

        Args:
            mappings: A Mapping object instance to install

        """
        self.logger.info(f"Installing mappings for {mappings.integrationName}")

        all_records = self.api.get_ontology_records(self._siemplify)
        records = [
            r for r in all_records if r.get("source") == mappings.integrationName
        ]

        record_id = (
            records[0].get("id")
            if records
            else (all_records[0].get("id") if all_records else None)
        )

        for rule in mappings.rules:
            if isinstance(rule, dict) and (
                "familyFields" in rule or "systemFields" in rule
            ):
                self.api.add_mapping_rules(rule.get("familyFields", []), record_id)
                self.api.add_mapping_rules(rule.get("systemFields", []), record_id)
            else:
                self.api.add_mapping_rules(rule, record_id)

    def install_workflows(self, workflows: list[Workflow]) -> None:
        """Install or update playbooks and blocks

        Args:
            workflows: A list of playbook instances to install

        Raises:
            Exception: When a playbook environment doesn't exist

        """
        # Validate all playbook environments exist as environments or environment groups
        environments = (
            self.api.get_environment_names(self._siemplify)
            + self.api.get_environment_group_names()
            + [ALL_ENVIRONMENTS_IDENTIFIER]
        )
        for p in workflows:
            invalid_environments = [
                x for x in (p.environments or []) if x not in environments
            ]
            if invalid_environments:
                raise Exception(
                    f"Playbook '{p.name}' is assigned to environment(s) that don't "
                    f"exist: {', '.join(invalid_environments)}. "
                    f"Available environments: {', '.join(environments)}"
                )

        workflows = list(set(workflows))
        siemplify_context: Context = get_context_factory(self._siemplify)
        cache: Cache[str, int] = Cache(siemplify_context)
        playbook_installer = WorkflowInstaller(
            self._siemplify, self.api, self.logger, cache
        )
        blocks, playbooks = [], []
        for workflow in workflows:
            if workflow.type == WorkflowTypes.BLOCK:
                blocks.append(workflow)

            else:
                playbooks.append(workflow)

        # Save blocks first
        for block in blocks:
            playbook_installer.install_workflow(block)

        playbook_installer.refresh_cache_item("playbooks")

        for playbook in playbooks:
            playbook_installer.install_workflow(playbook)

    def install_job(self, job: Job) -> None:
        """Installs or updates a job instance

        Args:
            job: A Job object instance to install

        """
        if not self._is_integration_installed(job.integration):
            self.logger.warn(
                f"Error installing job {job.name} - Job integration ({job.integration}) "
                "is not installed",
            )
            return

        job_definition_id = None
        if platform_supports_1p_api():
            try:
                integration_jobs = self.api.get_integration_jobs(
                    self._siemplify, job.integration
                )
                job_def = next(
                    (
                        x
                        for x in integration_jobs
                        if x.get("displayName") == job.raw_data.get("job")
                        or x.get("displayName") == job.raw_data.get("displayName")
                        or x.get("displayName") == job.name
                    ),
                    None,
                )
                if job_def:
                    job_definition_id = str(job_def.get("id"))
                    job.raw_data["jobDefinitionId"] = job_definition_id
            except Exception as e:
                self.logger.warn(
                    f"Failed to retrieve job definition for {job.name}: {e}"
                )

            existing_job = next(
                (
                    x
                    for x in self.api.get_jobs(
                        chronicle_soar=self._siemplify, enrich=False
                    )
                    if x.get("displayName") == job.raw_data.get("displayName")
                ),
                None,
            )
            if existing_job:
                job.raw_data["id"] = existing_job.get("id")
                resource_name = existing_job.get("name")
                if resource_name:
                    self.api.update_job_instance(resource_name, job.raw_data)
                    return
                else:
                    self.logger.warn(f"Job {job.name} exists but has no resource name.")
        else:
            integration_cards = next(
                (
                    x
                    for x in self.api.get_ide_cards(job.integration)
                    if x["identifier"] == job.integration
                ),
                {},
            ).get("cards", None)
            if integration_cards:
                job_def_id = next(
                    (
                        x
                        for x in integration_cards
                        if x.get("type") == 2 and x.get("name") == job.name
                    ),
                    None,
                )
                if job_def_id:
                    job.raw_data["jobDefinitionId"] = job_def_id.get("id")

            existing_job = next(
                (
                    x
                    for x in self.api.get_jobs(
                        chronicle_soar=self._siemplify, enrich=False
                    )
                    if x.get("name") == job.name or x.get("displayName") == job.name
                ),
                None,
            )
            if existing_job:
                job.raw_data["id"] = existing_job.get("id")

        self.api.add_job(job.raw_data, job_definition_id=job_definition_id)

    def generate_root_readme(self) -> str:
        """Generates the readme file contents for the root of the repository

        Contains all assets currently in the repository

        Returns: Readme file contents
        """

        def strip_new_lines(s: str):
            # Description might be None
            return s.replace("\n", "").strip() if s else s

        integrations = [
            {
                "name": integration.definition["DisplayName"],
                "description": strip_new_lines(integration.definition["Description"]),
            }
            for integration in self.content.get_integrations()
        ]

        playbooks = [
            {
                "name": playbook.name,
                "description": strip_new_lines(playbook.description),
            }
            for playbook in self.content.get_playbooks()
        ]

        connectors = [
            {
                "name": connector.name,
                "description": strip_new_lines(connector.description),
                "hasMappings": (
                    True if self.content.get_mapping(connector.integration) else False
                ),
            }
            for connector in self.content.get_connectors()
        ]

        jobs = [
            {
                "name": job.name,
                "displayName": job.displayName,
                "description": strip_new_lines(job.description),
            }
            for job in self.content.get_jobs()
        ]

        visual_families = [
            {"name": vf.name, "description": strip_new_lines(vf.description)}
            for vf in self.content.get_visual_families()
        ]

        readme = Template(ROOT_README)
        return readme.render(
            connectors=connectors,
            integrations=integrations,
            jobs=jobs,
            visualFamilies=visual_families,
            playbooks=playbooks,
        )

    def update_readme(self, readme: str, base_path: str = "") -> None:
        """Creates or updates a readme file in basePath

        Valid base_path format:
        - "Integrations"
        - "Playbooks/PlaybookName/"

        Args:
            readme: The readme contents
            base_path: Base path in the repo to write the readme file. Writes to root by default.

        """
        if base_path and not base_path.endswith("/"):
            base_path += "/"
        self.git_client.update_objects([File(f"{base_path}README.md", readme)])

    def commit_and_push(self, message: str) -> None:
        """Commits all the changes and pushes the commit to the repo

        Args:
            message: The commit message

        """
        if self.content.metadata.get_setting_by_name("update_root_readme"):
            # Generate root readme
            root_readme = self.generate_root_readme()
            self.update_readme(root_readme)

        self.content.metadata.system_version = self.api.get_system_version()
        self.content.push_metadata()
        self.git_client.commit_and_push(message)

    @property
    def _marketplace_integrations(self) -> list[dict]:
        if "marketplace" not in self._cache:
            self._cache["marketplace"] = self.api.get_store_data()
        return self._cache.get("marketplace")

    def clear_cache(self) -> None:
        self._cache = {}

    def refresh_cache_item(self, item_name) -> None:
        if item_name in self._cache:
            del self._cache[item_name]

    def _is_commercial_integration(self, integration_name: str) -> bool:
        """Check if an integration is available in the marketplace (commercial)."""
        if not self._marketplace_integrations:
            return False
        return any(
            isinstance(x, dict)
            and (
                x.get("identifier") == integration_name
                or x.get("name", "").split("/")[-1] == integration_name
                or x.get("displayName") == integration_name
            )
            for x in self._marketplace_integrations
        )

    def install_marketplace_integration(
        self, integration_name: str, fallback_version: str | None = None
    ) -> bool:
        """Installs or update an integration from the marketplace.

        Args:
            integration_name: Name of the integration to install
            fallback_version: Version to use if not found in marketplace

        Returns: True if the integration was installed successfully, otherwise False

        """
        store_integration = next(
            (
                x
                for x in self._marketplace_integrations
                if isinstance(x, dict)
                and (
                    x.get("identifier") == integration_name
                    or x.get("name", "").split("/")[-1] == integration_name
                    or x.get("displayName") == integration_name
                )
            ),
            None,
        )

        version = (
            store_integration.get("version", fallback_version)
            if store_integration
            else fallback_version
        )
        is_certified = (
            store_integration.get(
                "isCertified", store_integration.get("certified", True)
            )
            if store_integration
            else True
        )

        if not version:
            self.logger.warn(
                f"Integration {integration_name} wasn't found in the marketplace and no fallback version provided",
            )
            return False
        try:
            install_integration(
                chronicle_soar=self._siemplify,
                integration_identifier=integration_name,
                integration_name=integration_name,
                version=version,
                is_certified=is_certified,
                override_mapping=False,
            )
            self.logger.info(f"{integration_name} installed successfully")
            return True
        except Exception as e:
            self.logger.warn(f"Couldn't install {integration_name} - {e}")
            return False

    def get_installed_integration_version(self, integration_name: str) -> str:
        """Get the currently installed integration version

        If the integration is not installed, "0.0" will be returned

        Args:
            integration_name: Name of the integration to check

        Returns: Integration version

        """
        version = next(
            (
                x.get("installedVersion", x.get("installed_version"))
                for x in self._marketplace_integrations
                if isinstance(x, dict)
                and (
                    x.get("identifier") == integration_name
                    or x.get("name", "").split("/")[-1] == integration_name
                    or x.get("displayName") == integration_name
                )
            ),
            "0.0",
        )
        return str(version) if version else "0.0"

    def _is_integration_installed(self, integration_name: str) -> bool:
        version = self.get_installed_integration_version(integration_name)
        return bool(version and version != "0.0")


class WorkflowInstaller:
    """Helper class for installing workflows"""

    def __init__(
        self,
        chronicle_soar: ChronicleSOAR,  # type: ignore
        api: SiemplifyApiClient,
        logger: SiemplifyLogger,
        mod_time_cache: Cache[str, int],
    ) -> None:
        self.chronicle_soar = chronicle_soar
        self.api: SiemplifyApiClient = api
        self.logger: SiemplifyLogger = logger
        self._mod_time_cache: Cache[str, int] = mod_time_cache
        self._cache: dict[str, Any] = {}

    def install_workflow(self, workflow: Workflow) -> None:
        """Save a playbook or block in the current platform

        Args:
            workflow: A Playbook object to install

        """
        if self._workflow_exists(workflow.name):
            self._update_workflow_if_needed(workflow)

        else:
            self.install_new_workflow(workflow)

    def _workflow_exists(self, __workflow_name: str, /) -> bool:
        """Check if a workflow exists (is installed) in the platform."""
        return __workflow_name in self._installed_playbooks

    def _update_workflow_if_needed(self, workflow: Workflow) -> None:
        if not self._workflow_was_modified(workflow):
            self.logger.info(f"Skipped update for unchanged workflow '{workflow.name}'")
            self._filter_and_save_context()
            return

        self._log_merge_conflicts(workflow)
        self.update_local_workflow(workflow)

    def _log_merge_conflicts(self, workflow: Workflow) -> None:
        if self._has_merge_conflicts(workflow):
            self.logger.warn(
                "Both the git playbook and local installed playbook were modified."
                "  Git version will override local changes!",
            )

    def _has_merge_conflicts(self, workflow: Workflow) -> bool:
        cached_time: int = self._mod_time_cache.get(workflow.name, -1)
        local_time: int = self._get_local_workflow_mod_time(workflow.name, -1)
        return min(local_time, workflow.modification_time) > cached_time

    def _workflow_was_modified(self, workflow: Workflow) -> bool:
        cached_time: int = self._mod_time_cache.get(workflow.name, -1)
        return workflow.modification_time > cached_time

    def update_local_workflow(self, workflow: Workflow) -> None:
        """Update an existing workflow in the platform."""
        self.logger.info(f"Updating existing workflow '{workflow.name}'")
        self._adjust_workflow_ids(workflow)
        self._remap_workflow_roles(workflow)
        self.api.save_playbook(workflow.raw_data)
        self._save_workflow_mod_time_to_context(workflow)
        self.logger.info(f"Workflow '{workflow.name}' was updated successfully")

    def _adjust_workflow_ids(self, workflow: Workflow) -> None:
        """Adjust workflow identifiers to match the existing workflow's
        (with the same name) identifiers.
        """
        playbook_id: str = self._installed_playbooks[workflow.name]["identifier"]
        local_playbook: dict[str, Any] = self.api.get_playbook(
            chronicle_soar=self.chronicle_soar, identifier=playbook_id
        )
        self._copy_ids_from_existing_workflow(workflow, local_playbook)
        self._process_steps(workflow, local_playbook)

    def install_new_workflow(self, workflow: Workflow) -> None:
        """Install a new workflow to the platform."""
        self.logger.info(f"Installing new workflow '{workflow.name}'")
        self._define_workflow_as_new(workflow)
        self._process_steps(workflow)
        self._remap_workflow_roles(workflow)
        self.api.save_playbook(workflow.raw_data)

        self.refresh_cache_item("playbooks")

        self._save_workflow_mod_time_to_context(workflow)
        self.logger.info(f"New workflow '{workflow.name}' was installed successfully")

    def _remap_workflow_roles(self, workflow: Workflow) -> None:
        """Remap the role IDs of a workflow overviewTemplate based on the roles available in the system.

        Args:
            workflow: The workflow object to remap roles for.
        """
        if not workflow.raw_data.get("overviewTemplates"):
            return

        roles_map = {
            role["name"]: role["id"]
            for role in self._soc_roles
            if "name" in role and "id" in role
        }

        for template in workflow.raw_data["overviewTemplates"]:
            role_names = template.pop("roleNames", None)
            if not role_names:
                continue

            valid_role_ids = []
            for role_name in role_names:
                if role_name in roles_map:
                    valid_role_ids.append(roles_map[role_name])
                else:
                    self.logger.warn(
                        f"Role '{role_name}' for view '{template.get('name')}' in workflow "
                        f"'{workflow.name}' does not exist in the destination system. It will be removed."
                    )

            template["roles"] = valid_role_ids

    def _process_steps(
        self,
        workflow: Workflow,
        installed_workflow: dict = None,
    ) -> None:
        """Iterate the playbook steps and assign the correct integration instances and block
        identifiers

        Args:
            workflow: Workflow to iterate steps
            installed_workflow: Optional current installed playbooks to copy identifiers

        """
        # A dict where the keys are the old step identifiers and values are the new step identifiers
        # Used for patching step relations
        identifier_mappings = {}
        # Flatten steps to include action containers
        old_steps = (
            self._flatten_playbook_steps(installed_workflow.get("steps"))
            if installed_workflow
            else None
        )

        for step in self._flatten_playbook_steps(workflow.raw_data.get("steps")):
            provider = step.get("actionProvider")
            step_type = step.get("type")

            step["workflowIdentifier"] = workflow.raw_data.get("identifier")
            # Take the step identifier if the same step instance name already exists.
            existing_step = (
                next(
                    (x for x in old_steps if self._is_matching_step(x, step)),
                    None,
                )
                if old_steps
                else None
            )
            if existing_step:
                old_steps.remove(existing_step)
                self.logger.info(
                    f"Step '{step.get('instanceName')}' was matched to local ID "
                    f"'{existing_step.get('identifier')}' and removed from the "
                    "search list to prevent duplicate matching."
                )
                old_step_identifier = step.get("identifier")
                identifier_mappings[old_step_identifier] = existing_step.get(
                    "identifier",
                )
                step["identifier"] = existing_step.get("identifier")
                step["originalStepIdentifier"] = existing_step.get(
                    "originalStepIdentifier",
                )

                step_debug_data = step.get("debugData")
                if step_debug_data and step_debug_data.get("originalStepIdentifier"):
                    step_debug_data["originalStepIdentifier"] = existing_step.get(
                        "originalStepIdentifier",
                    )
                if step_debug_data and step_debug_data.get(
                    "originalWorkflowIdentifier",
                ):
                    step_debug_data["originalWorkflowIdentifier"] = (
                        installed_workflow.get("originalPlaybookIdentifier")
                    )

            if step_type == 0 and provider == "Scripts":  # Regular Action
                self._assign_integration_instance_to_step(
                    step,
                    workflow.environments,
                    existing_step,
                )
            elif step_type == 5:  # Nested Workflow
                self._link_nested_block_step(step)

        for relation in (workflow.raw_data.get("stepsRelations") or []):
            if relation.get("fromStep") in identifier_mappings:
                relation["fromStep"] = identifier_mappings.get(relation.get("fromStep"))
            if relation.get("toStep") in identifier_mappings:
                relation["toStep"] = identifier_mappings.get(relation.get("toStep"))

        self._adjust_loop_keys_and_parameters(identifier_mappings, workflow)

    def _adjust_loop_keys_and_parameters(self, identifier_mappings, workflow):
        for step in self._flatten_playbook_steps(workflow.raw_data.get("steps")):
            if step.get("startLoopStepIdentifier"):
                mapped_id = identifier_mappings.get(step["startLoopStepIdentifier"])
                if mapped_id:
                    step["startLoopStepIdentifier"] = mapped_id

            if step.get("endLoopStepIdentifier"):
                mapped_id = identifier_mappings.get(step["endLoopStepIdentifier"])
                if mapped_id:
                    step["endLoopStepIdentifier"] = mapped_id

            parameters = step.get("parameters", [])
            for param in parameters:
                param_name = param.get("name")
                param_value = param.get("value")

                # Handle Start/EndLoopStepIdentifier parameter
                if (
                    param_name in {"StartLoopStepIdentifier", "EndLoopStepIdentifier"}
                    and param_value
                ):
                    mapped_id = identifier_mappings.get(param_value)
                    if mapped_id:
                        param["value"] = mapped_id

    def _save_workflow_mod_time_to_context(self, workflow: Workflow) -> None:
        self.refresh_cache_item("playbooks")
        new_mod_time: int = self._get_local_workflow_mod_time(workflow.name, -1)
        self._mod_time_cache[workflow.name] = new_mod_time
        self._filter_and_save_context()

    def _filter_and_save_context(self) -> None:
        self._mod_time_cache.filter_items(set(self._installed_playbooks))
        self._mod_time_cache.push_local_to_external()

    def _get_local_workflow_mod_time(
        self,
        __workflow_name: str,
        default: int | None = None,
        /,
    ) -> int:
        playbook = self._installed_playbooks.get(__workflow_name)
        if not playbook:
            return default
        return playbook.get("modificationTimeUnixTimeInMs", default)

    @property
    def _installed_playbooks(self) -> dict[str, dict[str, Any]]:
        """Currently installed playbooks and blocks"""
        if "playbooks" not in self._cache:
            self._cache["playbooks"] = {
                x.get("name"): x
                for x in self.api.get_playbooks(chronicle_soar=self.chronicle_soar)
            }
        return self._cache.get("playbooks")

    @property
    def _soc_roles(self) -> list[dict[str, Any]]:
        """Currently configured SOC roles"""
        if "soc_roles" not in self._cache:
            self._cache["soc_roles"] = self.api.get_soc_roles()
        return self._cache.get("soc_roles") or []

    @property
    def _playbook_categories(self) -> dict:
        """Currently configured playbook categories"""
        if "categories" not in self._cache:
            self._cache["categories"] = {
                x.get("name"): x for x in self.api.get_playbook_categories()
            }
        return self._cache.get("categories")

    def refresh_cache_item(self, item_name) -> None:
        if item_name in self._cache:
            del self._cache[item_name]

    def _assign_integration_instance_to_step(
        self,
        step: dict,
        environments: list,
        existing_step: dict = None,
    ) -> None:
        """Reconfigure an integration instance of a workflow step.

        If old_steps is supplied, It will first try to match the same step in the old playbook and
        assign the step to the same integration instance.
        Otherwise, If the playbook is assigned to only one environment (and not all environments),
        it will assign the first integration instance it finds.
        If the playbook is assigned to All Environments or more than one environment, The step will
        be set to dynamic mode and assigned to the first shared instance, or None if it doesn't
        exist.

        Args:
            step: The step to reconfigure
            environments: Playbook assigned environments, for searching integration instances
            existing_step: Optional - if the step is already defined, take the integration instance
            from it instead

        """
        if existing_step:
            instance = self._get_step_parameter_by_name(
                existing_step,
                "IntegrationInstance",
            ).get("value")
            fallback = self._get_step_parameter_by_name(
                existing_step,
                "FallbackIntegrationInstance",
            ).get("value")
            # Validate the existing instance before copying it.
            # If it's invalid (e.g. from a prior failed import), fall through
            # to the instance-discovery logic below.
            instance_to_validate = (
                fallback if instance == "AutomaticEnvironment" else instance
            )
            if instance_to_validate and self._is_valid_existing_instance(
                step.get("integration"),
                instance_to_validate,
                environments,
            ):
                self._set_step_parameter_by_name(
                    step,
                    "IntegrationInstance",
                    instance,
                )
                self._set_step_parameter_by_name(
                    step,
                    "FallbackIntegrationInstance",
                    fallback,
                )
                return

        instance_display_name = self._get_instance_display_name(
            step,
            "IntegrationInstance",
            "InstanceDisplayName",
        )

        fallback_instance_display_name = self._get_instance_display_name(
            step,
            "FallbackIntegrationInstance",
            "FallbackInstanceDisplayName",
        )

        fallback_instance_id = self.api.get_integration_instance_id_by_name(
            self.chronicle_soar,
            step.get("integration"),
            environments=environments,
            display_name=fallback_instance_display_name,
            consider_404_to_none=True,
        )
        # If the playbook is for one specific environment, choose the first integration instance
        # from that environment. Otherwise, set the step to dynamic mode and set the first shared
        # integration instance as fallback
        if len(environments) == 1 and environments[0] != ALL_ENVIRONMENTS_IDENTIFIER:
            integration_instances = self._find_integration_instances_for_step(
                step.get("integration"),
                environments[0],
            )
            # Fallback: also check the shared environment if no instances
            # found in the playbook's specific environment
            if not integration_instances:
                integration_instances = self._find_integration_instances_for_step(
                    step.get("integration"),
                    ALL_ENVIRONMENTS_IDENTIFIER,
                )
            if integration_instances:
                instance_id = self.api.get_integration_instance_id_by_name(
                    self.chronicle_soar,
                    step.get("integration"),
                    environments=environments,  # type: ignore
                    display_name=instance_display_name,
                    consider_404_to_none=True,
                )
                self._set_step_parameter_by_name(
                    step,
                    "IntegrationInstance",
                    instance_id or integration_instances[0].identifier,
                )
                self._set_step_parameter_by_name(
                    step,
                    "FallbackIntegrationInstance",
                    fallback_instance_id,
                )
        else:
            integration_instances = self._find_integration_instances_for_step(
                step.get("integration"),
                ALL_ENVIRONMENTS_IDENTIFIER,
            )
            # Fallback: check individual environments if no shared instances
            if not integration_instances:
                for env in environments:
                    if env == ALL_ENVIRONMENTS_IDENTIFIER:
                        continue
                    integration_instances = self._find_integration_instances_for_step(
                        step.get("integration"),
                        env,
                    )
                    if integration_instances:
                        break
            self._set_step_parameter_by_name(
                step,
                "IntegrationInstance",
                "AutomaticEnvironment",
            )
            if integration_instances:
                self._set_step_parameter_by_name(
                    step,
                    "FallbackIntegrationInstance",
                    fallback_instance_id or integration_instances[0].identifier,
                )
            else:
                self._set_step_parameter_by_name(
                    step,
                    "FallbackIntegrationInstance",
                    fallback_instance_id,
                )

    def _get_instance_display_name(
        self,
        step: dict,
        parameter_name: str,
        display_name_key: str,
    ) -> str | None:
        """Helper to get the display name of an integration instance parameter."""
        param_json = self._get_step_parameter_by_name(step, parameter_name)

        if param_json is not None:
            return param_json.get(display_name_key)

        return None

    def _find_integration_instances_for_step(
        self,
        integration_name: str,
        environment: str,
    ) -> list[dict]:
        """Find integration instances available for integration per environment.

        Returns configured instances if any exist; otherwise falls back to
        unconfigured instances to preserve backward compatibility while still
        enabling a fallback when no configured instances are available.

        Args:
            integration_name: The integration name to look for
            environment: The environment to fetch the integration instances

        Returns:
            A list of integration instances, preferring configured ones.

        """
        cache_key = f"integration_instances_{environment}"
        if cache_key not in self._cache:
            self._cache[cache_key] = (
                self.api.get_integrations_instances(
                    chronicle_soar=self.chronicle_soar, environment=environment
                )
                or []
            )

        instances = self._cache.get(cache_key, [])

        filtered_instances = [
            x for x in instances if x.integration_identifier == integration_name
        ]

        configured_instances = [
            x for x in filtered_instances if x.is_configured
        ]
        if configured_instances:
            return sorted(configured_instances, key=lambda x: x.instance_name or "")

        # Fallback: return unconfigured instances sorted by name when no configured
        # instances are available, so callers can still find something to assign.
        return sorted(filtered_instances, key=lambda x: x.instance_name or "")

    def _is_valid_existing_instance(
        self,
        integration_name: str,
        instance_id: str,
        environments: list[str],
    ) -> bool:
        """Check if an instance ID exists among the available integration instances.

        Args:
            integration_name: The integration identifier to check.
            instance_id: The instance UUID to validate.
            environments: Playbook assigned environments to search.

        Returns:
            True if the instance exists in any of the playbook's environments
            or in the shared environment.
        """
        envs_to_check = {*environments, ALL_ENVIRONMENTS_IDENTIFIER}
        for env in envs_to_check:
            instances = self._find_integration_instances_for_step(
                integration_name,
                env,
            )
            if any(x.identifier == instance_id for x in instances):
                return True

        return False

    @staticmethod
    def _flatten_playbook_steps(steps: list) -> list[dict]:
        """Flatten playbook steps with parallel actions to one list

        Args:
            steps: The playbook steps to flatten

        Returns:
            Flattened list of steps

        """
        flat_steps = []
        for step in (steps or []):
            if step.get("actionProvider") == "ParallelActionsContainer":
                flat_steps.extend(step.get("parallelActions"))
            flat_steps.append(step)
        return flat_steps

    def _set_step_parameter_by_name(
        self,
        step: dict,
        parameter_name: str,
        parameter_value: str | None,
    ):
        """Set the value of a step parameter

        Args:
            step: The step to reconfigure
            parameter_name: Name of the parameter to reconfigure
            parameter_value: New value of the parameter

        """
        self._get_step_parameter_by_name(step, parameter_name)["value"] = (
            parameter_value
        )

    @staticmethod
    def _is_matching_step(step_1: SingleJson, step_2: SingleJson) -> bool:
        """Checks if step 'step_1' matches the key attributes of 'step_2'."""
        return (
            step_1.get("instanceName") == step_2.get("instanceName")
            and step_1.get("actionProvider") == step_2.get("actionProvider")
        )

    @staticmethod
    def _get_step_parameter_by_name(step: dict, parameter_name: str) -> dict | None:
        """Get a workflow step parameter by name

        Args:
            step: The step to get the parameter from
            parameter_name: Name of the parameter

        Returns:
            The parameter dict instance, or None if not found

        """
        return next(
            (x for x in step.get("parameters") if x.get("name") == parameter_name),
            None,
        )

    @staticmethod
    def _copy_ids_from_existing_workflow(workflow: Workflow, other: dict) -> None:
        """Reconfigure 'workflow' values according to 'other' workflow

        Args:
            workflow: The workflow to copy the ids to
            other: A dict of the other workflow to copy the ids from

        """
        workflow.raw_data["id"] = other.get("id")
        workflow.raw_data["identifier"] = other.get("identifier")
        workflow.raw_data["originalPlaybookIdentifier"] = other.get(
            "originalPlaybookIdentifier",
        )
        workflow.raw_data["trigger"]["id"] = other.get("trigger").get("id")
        workflow.raw_data["trigger"]["identifier"] = other.get("trigger").get(
            "identifier",
        )
        workflow.raw_data["categoryName"] = other.get("categoryName")
        workflow.raw_data["categoryId"] = other.get("categoryId")

    def _define_workflow_as_new(self, workflow: Workflow) -> None:
        """Generate a new identifier and create the playbook category if it doesn't exist

        Args:
            workflow: A new workflow to reconfigure

        """
        workflow.raw_data["identifier"] = workflow.raw_data[
            "originalPlaybookIdentifier"
        ] = str(uuid.uuid4())
        if "trigger" in workflow.raw_data and workflow.raw_data["trigger"] is not None:
            workflow.raw_data["trigger"]["id"] = 0
            workflow.raw_data["trigger"]["identifier"] = str(uuid.uuid4())
        if workflow.category not in self._playbook_categories:
            category = self.api.create_playbook_category(workflow.category)
            self.refresh_cache_item("categories")
        else:
            category = self._playbook_categories.get(workflow.category)

        workflow.raw_data["categoryId"] = category.get("id")

    def _link_nested_block_step(self, step: dict) -> None:
        """Links a nested block step to the correct block that is stored on the system

        Args:
            step: A nested workflow step to reconfigure

        """
        if (
            step.get("name") in self._installed_playbooks
            and self._installed_playbooks[step.get("name")].get("playbookType")
            == WorkflowTypes.BLOCK.value
        ):
            nested_workflow_identifier = self._get_step_parameter_by_name(
                step,
                "NestedWorkflowIdentifier",
            )
            if nested_workflow_identifier:
                nested_workflow_identifier["value"] = self._installed_playbooks[
                    step.get("name")
                ].get("identifier")
