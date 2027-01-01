from __future__ import annotations

from collections.abc import Iterable

from integration_testing import router
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession, Response, RouteFunction

from internetdata.tests.core.product import InternetData


class InternetDataSession(MockSession[MockRequest, MockResponse, InternetData]):
    def get_routed_functions(self) -> Iterable[RouteFunction[Response]]:
        return [self.sdk, self.api]

    @router.post(r"/api/external/v1/sdk/.+")
    def sdk(self, request: MockRequest) -> MockResponse:
        """The platform's own calls, which update entities and add insights."""
        if "nsight" in request.url.path and self._product.refuses_insights:
            return MockResponse(content={"error": "no"}, status_code=500)
        self._product.updated += "UpdateEntities" in request.url.path
        return MockResponse(content={}, status_code=200)

    @router.get(r"/.+")
    def api(self, request: MockRequest) -> MockResponse:
        path = request.url.path.lstrip("/")
        if path in self._product.busy:
            self._product.busy.remove(path)
            return MockResponse(content={"error": "busy"}, status_code=429, headers={"Retry-After": "1"})
        status, body = self._product.answer(path)
        return MockResponse(content=body, status_code=status)
