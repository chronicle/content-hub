from __future__ import annotations

import json
from typing import Iterable

from integration_testing import router
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession, Response, RouteFunction
from TIPCommon.types import SingleJson

from elliot_by_vision.tests.core.product import Vision


class VisionResponse(MockResponse):
    """A mock response the client can read in chunks, as it does with stream=True."""

    def __init__(self, content: SingleJson | str = "", status_code: int = 200) -> None:
        super().__init__(content=content, status_code=status_code)
        self._content_consumed = True


def _body(request: MockRequest) -> SingleJson:
    if "json" in request.kwargs and request.kwargs["json"] is not None:
        return request.kwargs["json"]
    data = request.kwargs.get("data")
    if isinstance(data, (bytes, str)) and data:
        return json.loads(data)
    return data or {}


class VisionSession(MockSession[MockRequest, MockResponse, Vision]):
    """Routes the Vision API and SOAR platform endpoints to the in-memory product."""

    def get_routed_functions(self) -> Iterable[RouteFunction[Response]]:
        return [
            self.collections,
            self.ip_profile,
            self.domain_profile,
            self.triage,
            self.sdk_post,
            self.sdk_get,
        ]

    def _auth(self) -> MockResponse | None:
        if self._product.auth_failure:
            return VisionResponse(content={"detail": "invalid key"}, status_code=401)
        return None

    @router.get(r"/taxii2/root/collections/?")
    def collections(self, _: MockRequest) -> MockResponse:
        denied = self._auth()
        if denied is not None:
            return denied
        return VisionResponse(content={"collections": []}, status_code=200)

    @router.get(r"/ip/[^/]+")
    def ip_profile(self, request: MockRequest) -> MockResponse:
        if self._product.rate_limited_once:
            self._product.rate_limited_once = False
            response = VisionResponse(content={"detail": "slow down"}, status_code=429)
            response.headers["Retry-After"] = "1"
            return response
        denied = self._auth()
        if denied is not None:
            return denied
        profile = self._product.ip_profiles.get(request.url.path.split("/")[-1])
        if profile is None:
            return VisionResponse(content={"detail": "not found"}, status_code=404)
        return VisionResponse(content=profile, status_code=200)

    @router.get(r"/domain/[^/]+")
    def domain_profile(self, request: MockRequest) -> MockResponse:
        denied = self._auth()
        if denied is not None:
            return denied
        profile = self._product.domain_profiles.get(request.url.path.split("/")[-1])
        if profile is None:
            return VisionResponse(content={"detail": "not found"}, status_code=404)
        return VisionResponse(content=profile, status_code=200)

    @router.post(r"/elliot/triage")
    def triage(self, request: MockRequest) -> MockResponse:
        self._product.triage_payloads.append(_body(request))
        if self._product.triage_status != 200:
            return VisionResponse(content={"detail": "error"}, status_code=self._product.triage_status)
        return VisionResponse(content=self._product.triage_response or {}, status_code=200)

    @router.post(r"/(api/external|v1alpha|v1beta|v1)/.*")
    def sdk_post(self, request: MockRequest) -> MockResponse:
        self._product.sdk_calls.append((request.url.path, _body(request)))
        return VisionResponse(content={}, status_code=200)

    @router.get(r"/(api/external|v1alpha|v1beta)/.*")
    def sdk_get(self, request: MockRequest) -> MockResponse:
        self._product.sdk_calls.append((request.url.path, {}))
        if "CaseMetadata" in request.url.path:
            return VisionResponse(content=self._product.case_metadata(), status_code=200)
        return VisionResponse(content={}, status_code=200)
