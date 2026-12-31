from __future__ import annotations

import pathlib
import sys
import types
from typing import Any
from unittest import mock

import pytest
import requests

MANAGERS_DIR = pathlib.Path(__file__).parent.parent / "core"
ACTIONS_DIR = pathlib.Path(__file__).parent.parent / "actions"
REPO_ROOT = pathlib.Path(__file__).parent.parent

for path in (MANAGERS_DIR, ACTIONS_DIR, REPO_ROOT):
    str_path = str(path)
    if str_path not in sys.path:
        sys.path.insert(0, str_path)

from soar_sdk.SiemplifyAction import SiemplifyAction  # noqa: E402
from TIPCommon.base.action import base_action as base_action_module  # noqa: E402

from vectra_rux.tests.core.product import VectraProduct  # noqa: E402
from vectra_rux.tests.core.session import MockVectraSession  # noqa: E402

DEFAULT_CONFIG = {
    "API Root": "https://test.vectra.ai",
    "Client ID": "test-client-id",
    "Client Secret": "test-client-secret",
}


@pytest.fixture
def product() -> VectraProduct:
    return VectraProduct()


@pytest.fixture(autouse=True)
def mock_session(monkeypatch: pytest.MonkeyPatch, product: VectraProduct) -> MockVectraSession:
    """Route every `requests` call VectraRUXManager makes to the in-memory mock.

    VectraRUXManager builds its own `requests.session()` for API calls, and
    VectraOAuthAdapter uses the module-level `requests.post` directly for the
    OAuth token endpoint, so both entry points are patched to the same
    MockVectraSession instance/product for a given test.
    """
    session = MockVectraSession(product)
    monkeypatch.setattr(requests, "Session", lambda: session)
    monkeypatch.setattr(requests, "session", lambda: session)
    monkeypatch.setattr(requests, "post", session.post)
    monkeypatch.setattr(requests, "get", session.get)
    return session


@pytest.fixture
def siemplify() -> SiemplifyAction:
    action = SiemplifyAction()
    action.set_configuration(DEFAULT_CONFIG)
    return action


def run_action(
    action_module: types.ModuleType,
    siemplify_action: Any,
    parameters: dict[str, Any],
) -> Any:
    """Runs an action module's `main()` with the given parameters against the
    provided (already-configured) SiemplifyAction test double, and returns
    the recorded ActionOutput.

    Procedural action scripts do `from SiemplifyAction import SiemplifyAction`,
    binding the class directly into their own module namespace, so the patch
    must target that name on the already-loaded action module, not the
    `SiemplifyAction` module itself.
    """
    siemplify_action.set_parameters(parameters)

    # Actions built on VectraRUXBaseAction (TIPCommon's `Action`) obtain their
    # SiemplifyAction from TIPCommon's `create_soar_action`, so that factory is
    # patched as well. Older procedural actions still bind `SiemplifyAction`
    # into their own namespace.
    original = getattr(action_module, "SiemplifyAction", None)
    if original is not None:
        action_module.SiemplifyAction = lambda: siemplify_action
    try:
        with mock.patch.object(base_action_module, "create_soar_action", lambda: siemplify_action):
            action_module.main()
    finally:
        if original is not None:
            action_module.SiemplifyAction = original

    return siemplify_action._output
