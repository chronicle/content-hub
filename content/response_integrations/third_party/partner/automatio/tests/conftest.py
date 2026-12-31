from __future__ import annotations

import io
from typing import Any

import pytest
import requests
import soar_sdk  # noqa: F401  (import first: it aliases the top-level SDK modules TIPCommon uses)
from integration_testing.common import use_live_api
from TIPCommon.base.utils import CreateSession

from automatio.tests.core.product import IMAGE, Automatio
from automatio.tests.core.session import AutomatioSession

pytest_plugins = ("integration_testing.conftest",)


@pytest.fixture
def automatio() -> Automatio:
    return Automatio()


@pytest.fixture
def image_requests() -> list[dict[str, Any]]:
    """The requests for a picture, which leave outside the API session."""
    return []


@pytest.fixture(autouse=True)
def script_session(
    monkeypatch: pytest.MonkeyPatch, automatio: Automatio, image_requests: list[dict[str, Any]]
) -> AutomatioSession:
    """Mock the Automatio API session and the picture store."""
    session: AutomatioSession = AutomatioSession(automatio)

    def get_image(url: str, **kwargs: object) -> requests.Response:
        image_requests.append({"url": url, **kwargs})
        response = requests.Response()
        response.status_code = 200
        response.raw = io.BytesIO(IMAGE)
        return response

    if not use_live_api():
        monkeypatch.setattr(CreateSession, "create_session", lambda *_: session)
        monkeypatch.setattr("requests.Session", lambda: session)
        monkeypatch.setattr("requests.get", get_image)
    return session
