from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from integration_testing import router
from integration_testing.platform.input_context import get_mock_input_context
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession
from TIPCommon.base import utils

from .common import CONFIG_PATH

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from TIPCommon.base.action import Action

pytest_plugins = ("integration_testing.conftest",)


class ProductSession(MockSession[MockRequest, MockResponse, list[Any]]):
    """Serves the queued (status, body) answers, in order."""

    def get_routed_functions(self) -> Iterable[Callable[..., Any]]:
        return [self.token, self.answer]

    @router.post(r"/.*/protocol/openid-connect/token")
    def token(self, _: MockRequest) -> MockResponse:
        return MockResponse(content={"access_token": "test-token"})

    @router.get(r"/.*")
    def answer(self, _: MockRequest) -> MockResponse:
        status, body = self._product.pop(0)
        if isinstance(body, Exception):
            raise body
        return MockResponse(content=body, status_code=status)


@pytest.fixture
def answers() -> list[Any]:
    return []


@pytest.fixture
def session(monkeypatch: pytest.MonkeyPatch, answers: list[Any]) -> ProductSession:
    mock = ProductSession(answers)
    monkeypatch.setattr(utils.CreateSession, "create_session", lambda: mock)
    monkeypatch.setattr("time.sleep", lambda _: None)
    return mock


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, session: ProductSession) -> Callable[..., Action]:
    """Run an action with the given parameters and return it."""
    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    monkeypatch.setattr(utils.SiemplifyAction, "get_configuration_from_server", lambda *_, **__: config)

    def _run(action_class: type[Action], parameters: dict[str, Any] | None = None) -> Action:
        context = get_mock_input_context({"parameters": parameters or {}})
        monkeypatch.setattr(utils.SiemplifyAction, "get_script_context", lambda *_: context)
        action = action_class()
        action.run()
        return action

    return _run
