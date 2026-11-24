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

"""Steps shared by the `mp execute ping` and `mp execute action` flows."""

from __future__ import annotations

from typing import TYPE_CHECKING

from mp.dev_env.utils import get_backend_api_or_raise, load_dev_env_config_or_raise
from mp.execute.resolution import match_remote_integration

if TYPE_CHECKING:
    from mp.dev_env.interfaces import DevEnvClient

__all__: list[str] = ["connect_client", "resolve_prod_id"]


def connect_client() -> DevEnvClient:
    """Load the `mp login` configuration and return an authenticated client.

    Returns:
        The authenticated dev-env client.

    """
    return get_backend_api_or_raise(load_dev_env_config_or_raise())


def resolve_prod_id(integration: str, *, client: DevEnvClient, production: bool) -> str:
    """Resolve the Production identifier of an integration installed on the platform.

    Args:
        integration: The user-supplied integration name.
        client: The authenticated client.
        production: Whether the run targets Production.

    Returns:
        The Production identifier.

    """
    return match_remote_integration(integration, client.get_installed_integrations(), production=production)
