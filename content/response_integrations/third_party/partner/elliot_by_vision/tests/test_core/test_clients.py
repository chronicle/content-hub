from __future__ import annotations

import pytest

from elliot_by_vision.core import vision_client
from elliot_by_vision.core.exceptions import VisionApiError
from elliot_by_vision.core.vision_client import VisionClient, VisionClientConfig
from elliot_by_vision.tests.common import C2_IP, fixture
from elliot_by_vision.tests.core.product import Vision
from elliot_by_vision.tests.core.session import VisionSession


def _vision() -> VisionClient:
    return VisionClient(VisionClientConfig("https://api.visionheight.com/", "key", True), sleep=lambda _: None)


def test_vision_429_is_retried(vision: Vision) -> None:
    vision.ip_profiles[C2_IP] = fixture("ip_c2.json")
    vision.rate_limited_once = True

    profile = _vision().get_ip_profile(C2_IP)

    assert profile == fixture("ip_c2.json")


def test_vision_error_message_hides_the_value(vision: Vision) -> None:
    vision.auth_failure = True

    with pytest.raises(VisionApiError) as error:
        _vision().get_ip_profile("101.33.206.145")

    assert "101.33.206.145" not in str(error.value)


def test_api_key_is_sent_per_request_not_stored_on_the_session(script_session: VisionSession, vision: Vision) -> None:
    _vision().test_connectivity()

    request = script_session.request_history[-1].request
    assert request.kwargs["headers"]["X-Api-Key"] == "key"
    assert "X-Api-Key" not in script_session.headers


def test_oversized_response_is_refused(vision: Vision, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vision_client, "MAX_RESPONSE_BYTES", 1024)
    vision.ip_profiles[C2_IP] = {"padding": "x" * 4096}

    with pytest.raises(VisionApiError, match="exceeds"):
        _vision().get_ip_profile(C2_IP)
