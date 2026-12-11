from __future__ import annotations

import pytest
import soar_sdk  # noqa: F401  (import first: it aliases the top-level SDK modules TIPCommon uses)
from integration_testing.common import use_live_api
from soar_sdk.SiemplifyBase import SiemplifyBase
from TIPCommon.base.utils import CreateSession

from elliot_by_vision.core import vision_client
from elliot_by_vision.tests.core.product import Vision
from elliot_by_vision.tests.core.session import VisionSession

pytest_plugins = ("integration_testing.conftest",)


@pytest.fixture
def vision() -> Vision:
    return Vision()


@pytest.fixture(autouse=True)
def script_session(monkeypatch: pytest.MonkeyPatch, vision: Vision) -> VisionSession:
    """Mock the Vision API session."""
    session: VisionSession = VisionSession(vision)
    if not use_live_api():
        monkeypatch.setattr(CreateSession, "create_session", lambda *_: session)
        monkeypatch.setattr("requests.Session", lambda: session)
        monkeypatch.setattr(vision_client.time, "sleep", lambda *_: None)
    return session


@pytest.fixture(autouse=True)
def sdk_session(monkeypatch: pytest.MonkeyPatch, vision: Vision) -> VisionSession:
    """Mock the SDK's own session (comments, tags, insights, entity updates)."""
    session: VisionSession = VisionSession(vision)
    if not use_live_api():
        monkeypatch.setattr(SiemplifyBase, "create_session", lambda *_: session)
    return session
