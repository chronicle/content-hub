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

import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from mp.dev_env import api, chronicle_api
from mp.dev_env.errors import AuthFailedError, NotLoggedInError

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson
    from mp.dev_env.interfaces import DevEnvClient

logger: logging.Logger = logging.getLogger(__name__)


CONFIG_PATH: Path = Path.home() / ".mp_dev_env.json"


def load_dev_env_config() -> SingleJson:
    """Load the dev environment configuration from the config file.

    Returns:
        The loaded configuration.

    Raises:
        typer.Exit: If the config file does not exist.

    """
    if not CONFIG_PATH.exists():
        logger.error(" Not logged in. Please run 'mp login' first. ")
        raise typer.Exit(1)
    with CONFIG_PATH.open(encoding="utf-8") as f:
        return json.load(f)


def get_backend_api(config: SingleJson) -> DevEnvClient:
    """Initialize and authenticate the backend client for the configured auth mode.

    Supports 'api_key', 'user_pass', and 'gcp' modes.

    Args:
        config: The loaded dev-env configuration.

    Returns:
        An authenticated client implementing the DevEnvClient protocol.

    Raises:
        typer.Exit: If authentication fails or the configuration is invalid.

    """
    auth_mode: str = config.get("auth_mode") or _infer_auth_mode(config)

    try:
        client: DevEnvClient = _build_client(auth_mode, config)
        client.login()
    except typer.Exit:
        raise
    except Exception as e:
        logger.exception("Authentication failed")
        raise typer.Exit(1) from e
    else:
        return client


def _build_client(auth_mode: str, config: SingleJson) -> DevEnvClient:
    if auth_mode == "api_key":
        return api.BackendAPI(
            api_root=config["api_root"],
            api_key=config["api_key"],
        )
    if auth_mode == "user_pass":
        return api.BackendAPI(
            api_root=config["api_root"],
            username=config["username"],
            password=config["password"],
        )
    if auth_mode == "gcp":
        return chronicle_api.ChronicleClient(
            project=config["project"],
            location=config["location"],
            instance=config["instance"],
            credentials_file=config.get("credentials_file"),
            api_root=config.get("api_root"),
        )

    logger.error("Unknown auth_mode in config: %s", auth_mode)
    raise typer.Exit(1)


def _infer_auth_mode(config: SingleJson) -> str:
    if config.get("api_key"):
        return "api_key"
    return "user_pass"


def load_dev_env_config_or_raise() -> SingleJson:
    """Load the dev environment configuration, raising a typed error when missing.

    Returns:
        The loaded configuration.

    Raises:
        NotLoggedInError: If the config file does not exist or cannot be parsed.

    """
    if not CONFIG_PATH.exists():
        msg: str = "Not logged in. Please run 'mp login' first."
        raise NotLoggedInError(msg)

    try:
        with CONFIG_PATH.open(encoding="utf-8") as f:
            config: SingleJson = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        msg = f"Could not read the dev-env configuration ({e}). Please run 'mp login' again."
        raise NotLoggedInError(msg) from e

    return config


def get_backend_api_or_raise(config: SingleJson) -> DevEnvClient:
    """Initialize and authenticate the backend client, raising a typed error on failure.

    Args:
        config: The loaded dev-env configuration.

    Returns:
        An authenticated client implementing the DevEnvClient interface.

    Raises:
        AuthFailedError: If the client cannot be built or authentication fails.

    """
    auth_mode: str = config.get("auth_mode") or _infer_auth_mode(config)
    try:
        client: DevEnvClient = _build_client(auth_mode, config)
        client.login()
    except typer.Exit as e:
        msg: str = f"Could not initialize the '{auth_mode}' backend client. Please run 'mp login' again."
        raise AuthFailedError(msg) from e
    except Exception as e:
        msg = f"Authentication failed for auth mode '{auth_mode}': {e}"
        raise AuthFailedError(msg) from e

    return client


def find_entity_identifier(
    entity_name_or_id: str | int,
    installed_entities: list[SingleJson] | None,
    entity_type_name: str,
    id_keys: tuple[str, ...] = ("Identifier", "identifier", "Id", "id"),
    name_keys: tuple[str, ...] = ("Name", "name", "DisplayName", "displayName"),
) -> int | str | None:
    """Find the entity identifier matching the given name or identifier.

    Args:
        entity_name_or_id: The entity name or identifier to search for.
        installed_entities: The list of installed entities fetched from SOAR.
        entity_type_name: Name of the entity type for logging (e.g., 'View', 'Custom Field').
        id_keys: Keys to check for the identifier.
        name_keys: Keys to check for the name.

    Returns:
        The matching entity identifier.

    Raises:
        typer.Exit: If the entity is not found in the installed entities.

    """
    str_entity_name_or_id = str(entity_name_or_id)

    for entity in installed_entities or []:
        identifier = None
        for key in id_keys:
            if key in entity and entity[key] is not None:
                identifier = entity[key]
                break

        name_values_lower = [str(entity[key]).lower() for key in name_keys if key in entity and entity[key] is not None]

        str_identifier = str(identifier) if identifier is not None else None

        if str_identifier and (
            str_entity_name_or_id.lower() == str_identifier.lower()
            or str_entity_name_or_id.lower() in name_values_lower
        ):
            return identifier

    logger.error("%s '%s' not found in installed entities in SOAR platform.", entity_type_name, entity_name_or_id)
    raise typer.Exit(1)
