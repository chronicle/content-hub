from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from integration_testing.platform.input_context import get_mock_input_context
from TIPCommon.base.utils import CreateSession, SiemplifyAction

from .common import CONFIG_PATH
from .core.product import WeightsAndBiases
from .core.session import WeightsAndBiasesSession

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType

pytest_plugins = ("integration_testing.conftest",)


@pytest.fixture
def product() -> WeightsAndBiases:
    return WeightsAndBiases()


@pytest.fixture(autouse=True)
def script_session(monkeypatch: pytest.MonkeyPatch, product: WeightsAndBiases) -> WeightsAndBiasesSession:
    session = WeightsAndBiasesSession(product)
    monkeypatch.setattr(CreateSession, "create_session", lambda: session)
    monkeypatch.setattr("time.sleep", lambda _: None)
    return session


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Run the main function of an action with the given parameters."""

    # set_metadata patches another copy of the SDK than the one TIPCommon loaded, so the class of TIPCommon is patched.
    def _run(action: ModuleType, parameters: dict[str, Any] | None = None) -> None:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        context = get_mock_input_context({"parameters": parameters or {}})
        monkeypatch.setattr(SiemplifyAction, "get_configuration_from_server", lambda *_, **__: config)
        monkeypatch.setattr(SiemplifyAction, "get_script_context", lambda *_: context)
        action.main()

    return _run
