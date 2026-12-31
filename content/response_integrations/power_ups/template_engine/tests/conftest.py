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
import pathlib
from typing import TYPE_CHECKING

import pytest
from integration_testing.common import use_live_api
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyBase import SiemplifyBase
from TIPCommon.base.utils import CreateSession

from ..actions.RenderTemplate import ExecutionScope
from .core.product import TemplateEngine
from .core.session import TemplateEngineSession

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

pytest_plugins = ("integration_testing.conftest",)


def pytest_configure(config: pytest.Config) -> None:
    """Register custom markers."""
    config.addinivalue_line(
        "markers",
        "execution_scope(scope): mark a test case to execute under a specific execution scope",
    )


@pytest.fixture(autouse=True)
def configure_execution_scope(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Patch SiemplifyAction.execution_scope based on the test's marker."""
    marker = request.node.get_closest_marker("execution_scope")
    scope_value = ExecutionScope.Alert

    if marker and str(marker.args[0]).strip().title() == "Case":
        scope_value = ExecutionScope.Case

    monkeypatch.setattr(SiemplifyAction, "execution_scope", scope_value, raising=False)


@pytest.fixture
def load_mock_data() -> SingleJson:
    """Helper to load mock JSON payloads dynamically."""
    mock_data_path = pathlib.Path(__file__).parent / "mock_data.json"
    return json.loads(mock_data_path.read_text(encoding="utf-8"))


@pytest.fixture
def template_engine() -> TemplateEngine:
    return TemplateEngine()


@pytest.fixture
def template_engine_session(template_engine: TemplateEngine) -> TemplateEngineSession:
    """Shared TemplateEngineSession instance across testing fixtures."""
    return TemplateEngineSession(template_engine)


@pytest.fixture(autouse=True)
def script_session(
    monkeypatch: pytest.MonkeyPatch,
    template_engine_session: TemplateEngineSession,
) -> TemplateEngineSession:
    """Mock TemplateEngine scripts' session and get back the request history."""
    if not use_live_api():
        monkeypatch.setattr(
            CreateSession,
            "create_session",
            lambda: template_engine_session,
        )
        monkeypatch.setattr("requests.Session", lambda: template_engine_session)

    return template_engine_session


@pytest.fixture(autouse=True)
def sdk_session(
    monkeypatch: pytest.MonkeyPatch,
    template_engine_session: TemplateEngineSession,
) -> TemplateEngineSession:
    """Mock SDK base session to bind TemplateEngineSession for SDK REST queries."""
    if not use_live_api():
        monkeypatch.setattr(
            SiemplifyBase,
            "create_session",
            lambda *_: template_engine_session,
        )

    return template_engine_session
