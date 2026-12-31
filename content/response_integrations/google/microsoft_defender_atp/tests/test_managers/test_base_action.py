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

import importlib
import inspect

from microsoft_defender_atp.core.base_action import BaseAction
from microsoft_defender_atp.tests import common

GRAPH_ACTIONS: set[str] = {"GetUserRelatedAlerts"}


def _base_action_subclasses() -> dict[str, type[BaseAction]]:
    """Return every BaseAction subclass defined in the actions package, by name."""
    subclasses: dict[str, type[BaseAction]] = {}
    for path in sorted((common.INTEGRATION_PATH / "actions").glob("*.py")):
        if path.stem == "__init__":
            continue
        module = importlib.import_module(f"microsoft_defender_atp.actions.{path.stem}")
        for _, member in inspect.getmembers(module, inspect.isclass):
            if issubclass(member, BaseAction) and member is not BaseAction:
                subclasses[member.__name__] = member
    return subclasses


def test_base_action_defaults_to_defender_api() -> None:
    """Actions must opt in to the Graph API; the default is the Defender API."""
    assert BaseAction.use_graph_api is False


def test_only_graph_actions_opt_in_to_graph_api() -> None:
    """Only actions that call Microsoft Graph endpoints may use a Graph token."""
    subclasses = _base_action_subclasses()

    assert GRAPH_ACTIONS <= set(subclasses)
    assert {name for name, action in subclasses.items() if action.use_graph_api} == GRAPH_ACTIONS
