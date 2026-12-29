from __future__ import annotations

import pytest
from soar_sdk.SiemplifyBase import SiemplifyBase

from internetdata.tests.core.product import InternetData
from internetdata.tests.core.session import InternetDataSession

pytest_plugins = ("integration_testing.conftest",)


@pytest.fixture
def api() -> InternetData:
    return InternetData()


@pytest.fixture(autouse=True)
def session(monkeypatch: pytest.MonkeyPatch, api: InternetData) -> InternetDataSession:
    mock = InternetDataSession(api)
    monkeypatch.setattr("requests.Session", lambda: mock)
    monkeypatch.setattr(SiemplifyBase, "create_session", lambda *_: mock)
    return mock
